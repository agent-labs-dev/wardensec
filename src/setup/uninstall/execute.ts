import { AttemptRefusal } from "../../gate/retire/freeze-attempt.js";
// The uninstall executor: runs ordered plan, one step at a time, after a typed approval, writing
// progress after every step.

import { ulidMs } from "../../authority/run-facts.js";
import {
  type AdministratorGroupsRead,
  type AfterUninstall,
  administratorGroupsFor,
  afterUninstallLine,
  afterUninstallOf,
  type Left,
  parseLeft,
} from "../../cli/footprint-view.js";
import { searchScopeLines } from "../../footprint/after-uninstall-scope.js";
import { type OrganizationState, organizationEndLines } from "../../footprint/organization-words.js";
import type { InstallInventory } from "../../footprint/record.js";
import { progressWords } from "../../footprint/uninstall-controllers.js";
import {
  type DefendHolds,
  holdInstructions,
  inventoryIncompleteWords,
  kubernetesEvidenceNote,
  type PlanStep,
  type UninstallPlan,
} from "../../footprint/uninstall-plan.js";
import { ProgressWriteError, sameRun } from "../../footprint/uninstall-progress-write.js";
import {
  ADMINISTRATOR_GROUPS,
  AWS_RECORDS,
  custodyWords,
  FINAL_CHECK_INCOMPLETE,
  recordWords,
  scannerScheduleResult,
  scannerScheduleUnverified,
  scheduledStays,
  TAG_SEARCH,
  uncheckedWords,
} from "../../footprint/uninstall-words.js";
import { AwsCallError } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import { SetupWindowSessionEnded } from "../../install/deploy-window-caller.js";
import type { RetainedWait } from "../../install/ecs-teardown.js";
import { redactString } from "../../redact/log-text.js";
import { awsFailureFacts, awsFailureLines } from "../aws-failure-words.js";
import { acceptSetupRefusals, raiseSetupRefusal } from "../refusal.js";
import { closeBudgetMs } from "../session-budget.js";
/** The stack whose deletion takes the notice topic (wardensec-hub.yaml `NoticeTopic`). */
import {
  continuingRemoval,
  createReceipts,
  defendHeldAgain,
  dnsWaitLine,
  earlierStep,
  endStep,
  finalTagSearch,
  INSTALL_SERVICE,
  proofStrays,
  receiptsChecked,
  removalName,
  stacksDeleting,
  startingStep,
  stillWaiting,
  stoppedBeforeRemaining,
  stoppedWaitingAfter,
  stoppedWaitingWindow,
  UNINSTALL_KUBERNETES_UNREAD,
  UNINSTALL_RECEIPTS_UNREAD,
  waitingForReceipts,
  waitSubject,
} from "../uninstall-words.js";
import { ecsWaitLine, waitForTaskDefinitions } from "./ecs-wait.js";
import { oncePerMinute, type Print, remindWhile, withReminder } from "./live.js";
import {
  initialProgress,
  type PhaseReceiptInput,
  type Progress,
  type ProgressStep,
  progressKey,
  type StepStatus,
  stepLine,
} from "./progress.js";
import { removalCommand, renderRemovalReport } from "./read-report.js";
import type { SessionStop } from "./session-end.js";

export const NOTICE_STACK = "wardensec-hub";

/**
 * What a read of one stack of the stacks step finds: removed by this removal (`done`), absent as approved, still
 * deleting under this removal's token (`deleting`), never asked to delete (`not_started`), standing after its delete
 * failed (`StackStillPresent`), or anything it cannot attribute (`RemovalUnconfirmed`).
 */
export type StackObservation =
  | "done"
  | "absent"
  | "deleting"
  | "not_started"
  | "StackStillPresent"
  | "RemovalUnconfirmed";
export type StepRun =
  | "removed"
  | "absent"
  | {
      readonly failed: string;
      readonly detail?: string;
      readonly done?: readonly string[];
      readonly awsError?: AwsCallError;
      readonly dnsPending?: true;
      readonly ecsPending?: true;
      /** Only the local settle check of this signed removal supplies this epoch time. */
      readonly retryAt?: number;
    };

/** The stacks step waits on deletes still running for two hours at most: twice what setup gives one stack's delete. */
export const STACKS_WAIT_MS = 2 * 3_600_000;
/** What the administrator session still needs once a lease has ended: the window's close, and a minute to ask. */
const sessionReserveMs = () => closeBudgetMs() + 60_000;
/** The pause before asking the install service again; within one ask the service itself watches the delete. */
export const ASK_AGAIN_MS = 60_000;
/** The answers that leave the stacks step undecided: the service said a delete still runs, or no answer came. */
const UNDECIDED = new Set(["RetireIncomplete", "RetireBatchPaused", "RetireNoAnswer", "AnswerLost"]);

export interface SignedReaderRetirement {
  remove(plan: UninstallPlan, uninstallId: string): Promise<void>;
  survivors(plan: UninstallPlan, uninstallId: string): Promise<unknown>;
}

export interface UninstallPorts {
  signedReaderRetirement?: SignedReaderRetirement;
  stackStatus?(name: string): string | undefined;
  readonly groupedStacks?: readonly string[];
  /**
   * The approved stacks whose state stops their removal, read before the first delete. One line for each. Empty: every
   * stack can go. Absent: not read.
   */
  blockedStacks?(): Promise<readonly string[]>;
  verifyCompleted?(step: PlanStep, status: "done" | "absent"): Promise<boolean>;
  stackOutcomes?(steps: readonly PlanStep[]): Promise<ReadonlyMap<number, StackObservation>>;
  /**
   * What Defend holds, read again immediately before a step that deletes a Defend stack: that step does not start
   * unless the read succeeds and nothing is held. Absent: not read again.
   */
  defendHolds?(): Promise<DefendHolds | null>;
  defendReferences?(): Promise<readonly string[]>;
  /** When the signed removal's window ends (epoch milliseconds). Unknown: the stacks step does not wait. */
  removalEndsAt?(): number | null | undefined;
  readonly sessionEndsAt?: number | undefined;
  /** Waits between asks of the install service. Absent: the stacks step does not wait. */
  sleep?(ms: number): Promise<void>;
  /** The longest one ask of the install service can take: how long the client waits for its answer. */
  readonly askMs?: number;
  completedStep?(n: number): "removed" | "absent" | null | undefined;
  namespaceInventory?(): Progress["namespace"];
  /**
   * Asked after something failed: the paragraph that ends the run when the administrator's session is over, else null.
   */
  sessionEnded?(stop: SessionStop): Promise<string | null>;
  /** Carries out one step under the administrator's session. Throws only when the answer is lost. */
  run(step: PlanStep, deferWait?: RetainedWait): Promise<StepRun>;
  approvalEvidence?(plan: Pick<UninstallPlan, "steps">): Promise<readonly string[]>;
  /** Writes `uninstall/<id>/progress.json` in the state bucket. */
  writeProgress(key: string, json: string, begin?: true): Promise<Progress | void>;
  drainReceipts?(): Promise<void>;
  stopScannerSchedule?(): Promise<StepRun>;
  freezeWriters?(): Promise<StepRun>;
  /** Mails the final report through the notice topic; false when it could not be sent. */
  mail(subject: string, lines: readonly string[]): Promise<boolean>;
  /** The after-uninstall tag search: `{ account, region, arn }` per resource still carrying the install's tag. */
  tagSearch(): Promise<unknown>;
  /** What wardensec-org still attaches to this account, read once the rest is proved gone. Absent for one account. */
  organizationState?(): Promise<OrganizationState>;
  /** The administrator's own network groups, proven now: they outlive the uninstall and are not strays. */
  readonly administratorGroups?: AdministratorGroupsRead;
  /** Epoch milliseconds. */
  now(): number;
  /** Whether running this step takes the notice topic with it. Absent: only the step that deletes wardensec-hub. */
  takesNoticeTopic?(step: PlanStep): boolean;
  /** Optional durable local phase receipt recorder (append-before-emit, zero elapsed-time credit). */
  recordReceipt?(input: PhaseReceiptInput): void;
}

export interface UninstallInput {
  readonly print?: Print;
  readonly plan: UninstallPlan;
  readonly inventory: InstallInventory;
  readonly uninstall_id: string;
  /** Whether a signed `install.decommission` is in force (the fold's install_records.decommissions). */
  readonly decommission_in_force: boolean;
  /** The typed approval, already read (readUninstallApproval). */
  readonly approved: boolean;
  /** A later run of a removal this machine approved before: it says where it goes on from. */
  readonly continuing?: boolean;
}

export type UninstallCode =
  | "UNINSTALL_REFUSED"
  | "UNINSTALL_NOT_APPROVED"
  | "UNINSTALL_STEP_FAILED"
  | "UNINSTALL_PROOF_FAILED"
  | "UNINSTALL_PROOF_NOT_READ"
  | "UNINSTALL_PROGRESS_UNWRITTEN"
  /** The administrator's session ended part way: nothing is recorded as failed, and a later run continues. */
  | "UNINSTALL_SESSION_EXPIRED"
  /** The hub's stack is removed under this removal: the rest is the after-hub resume's (uninstall-entry.ts). */
  | "UNINSTALL_AFTER_HUB";

acceptSetupRefusals(["UNINSTALL_PROOF_FAILED", "UNINSTALL_PROOF_NOT_READ"], "APPROVED");

export interface UninstallResult {
  readonly ok: boolean;
  readonly code: UninstallCode | null;
  readonly progress: Progress | null;
  readonly lines: readonly string[];
  /** The deletions AWS has scheduled and carries out by itself, for the final "What stays" text. */
  readonly stays?: readonly string[];
  /** What the final search found, for the final "What stays" text: only what stands now is named there. */
  readonly search?: AfterUninstall;
  /** What the organization's administrator still has to do, for the same text. */
  readonly organization?: OrganizationState;
}

const iso = (ms: number): string => `${new Date(Math.floor(ms / 1000) * 1000).toISOString().slice(0, 19)}Z`;

// ---- the typed approval ----

/** What the operator types to start the uninstall: the install id, nothing shorter. */
export function uninstallPrompt(install_id: string): string {
  return `To remove this install, type its id:  ${install_id}`;
}

/** True only for the install id itself; `y`, Enter and anything else are no. */
export async function confirmUninstall(
  ask: (question: string) => Promise<string>,
  install: string,
  explicit?: string,
  question = uninstallPrompt(install),
): Promise<boolean> {
  return explicit === undefined ? readUninstallApproval(await ask(question), install) : explicit === install;
}

export function readUninstallApproval(typed: string, install_id: string): boolean {
  return typed.trim().toLowerCase() === install_id.toLowerCase() && install_id.length > 0;
}

// ---- the run ----

class Run {
  #p: Progress;
  readonly #initial: Progress;
  readonly #ports: UninstallPorts;
  readonly #key: string;
  writeFault: string[] = [];
  conflict = false;

  constructor(ports: UninstallPorts, p: Progress) {
    this.#initial = p;
    this.#ports = ports;
    this.#p = p;
    this.#key = progressKey(p.uninstall_id);
  }

  get progress(): Progress {
    return this.#p;
  }

  async write(patch: Partial<Progress>, begin?: true): Promise<boolean> {
    const namespace = this.#ports.namespaceInventory?.();
    this.#p = Object.freeze({
      ...(begin ? this.#initial : this.#p),
      ...(namespace ? { namespace } : {}),
      ...patch,
      updated_at: iso(this.#ports.now()),
    });
    try {
      const prior = await this.#ports.writeProgress(this.#key, `${JSON.stringify(this.#p, null, 2)}\n`, begin);
      if (prior) {
        if (!begin || !sameRun(this.#p, prior))
          throw new ProgressWriteError(raiseSetupRefusal("RETIRE_PROGRESS_REGRESSION", "APPROVED"));
        this.#p = prior;
      }
      this.writeFault = [];
      this.conflict = false;
      return true;
    } catch (error) {
      this.conflict = error instanceof ProgressWriteError && error.code === "RETIRE_PROOF_CONFLICT";
      if (error instanceof ProgressWriteError || error instanceof AttemptRefusal) this.writeFault = [error.message];
      return false;
    }
  }

  steps(n: number, status: StepStatus, code?: string): ProgressStep[] {
    return this.#p.steps.map((s) => (s.n === n ? { ...s, status, ...(code === undefined ? {} : { code }) } : s));
  }

  async mail(extra: readonly string[] = [], includeProgress = true): Promise<boolean> {
    if (this.#p.report_mailed_at !== null) return true;
    const subject = `Warden uninstall of ${this.#p.install_id}: progress report`;
    const sent = await this.#ports
      .mail(subject, [...(includeProgress ? progressWords(this.#p) : []), ...extra])
      .catch(() => false);
    return !sent || this.write({ report_mailed_at: iso(this.#ports.now()) });
  }
}

const DEFEND_STACKS: ReadonlySet<string> = new Set([STACK_NAMES.defend, STACK_NAMES.memberDefend]);

/** Whether this step deletes a Defend stack: its own target, or one of the pending stacks deleted with it. */
function deletesDefend(
  step: PlanStep,
  steps: readonly ProgressStep[],
  grouped: readonly string[] | undefined,
): boolean {
  if (step.action !== "delete_stack") return false;
  if (DEFEND_STACKS.has(step.target)) return true;
  if (grouped?.includes(step.target) !== true) return false;
  return steps.some(
    (s) =>
      s.action === "delete_stack" &&
      s.status === "pending" &&
      grouped.includes(s.target) &&
      DEFEND_STACKS.has(s.target),
  );
}

// The record keeps two numbers of the final search; what it found is said from the search itself (`searchLines`).
const finish = (run: Run, ok: boolean, code: UninstallCode | null, extra: readonly string[] = []): UninstallResult =>
  Object.freeze({
    ok,
    code,
    progress: run.progress,
    lines: Object.freeze([...progressWords({ ...run.progress, proof: null }), ...extra]),
  });

/** A final check that searched and could not finish: the steps, that it is not complete, then what the search found. */
const incomplete = (run: Run, code: UninstallCode, extra: readonly string[]): UninstallResult =>
  Object.freeze({
    ok: false,
    code,
    progress: run.progress,
    lines: Object.freeze([
      ...progressWords({ ...run.progress, state: "proving", proof: null }),
      FINAL_CHECK_INCOMPLETE,
      ...extra,
    ]),
  });

const LAST_PROGRESS_UNCONFIRMED =
  "The last progress update could not be confirmed. The report above records the outcomes observed by this run.";

const unwritten = (run: Run, details: readonly string[] = []): UninstallResult => {
  if (run.conflict)
    return {
      ok: false,
      code: raiseSetupRefusal("UNINSTALL_PROGRESS_UNWRITTEN", "APPROVED"),
      progress: null,
      lines: [...details, ...run.writeFault, "Run warden uninstall again to check what remains."],
    };
  const extra = [...details, ...run.writeFault, LAST_PROGRESS_UNCONFIRMED];
  return run.progress.state === "proof_not_read" && details.length > 0
    ? incomplete(run, "UNINSTALL_PROGRESS_UNWRITTEN", extra)
    : finish(run, false, "UNINSTALL_PROGRESS_UNWRITTEN", extra);
};

/** Runs the plan. Returns what happened in words, the last progress written, and a code when it did not finish. */
export async function executeUninstall(ports: UninstallPorts, x: UninstallInput): Promise<UninstallResult> {
  if (x.plan.refusal !== null) {
    return {
      ok: false,
      code: raiseSetupRefusal("UNINSTALL_REFUSED", "APPROVED"),
      progress: null,
      lines: ["Nothing was started.", ...refusalLines(x)],
    };
  }
  if (kubernetesEvidenceNote(x.inventory) !== null) {
    return {
      ok: false,
      code: raiseSetupRefusal("UNINSTALL_REFUSED", "APPROVED"),
      progress: null,
      lines: [
        "Nothing was started.",
        ...renderRemovalReport("R0", {
          path: "signed",
          prerequisite: UNINSTALL_KUBERNETES_UNREAD,
          noChangesVerified: true,
          command: removalCommand(),
        }),
      ],
    };
  }
  if (!x.approved) {
    return {
      ok: false,
      code: raiseSetupRefusal("UNINSTALL_NOT_APPROVED", "APPROVED"),
      progress: null,
      lines: ["Nothing was started."],
    };
  }
  if (ports.signedReaderRetirement !== undefined && !x.decommission_in_force) {
    return {
      ok: false,
      code: raiseSetupRefusal("UNINSTALL_REFUSED", "APPROVED"),
      progress: null,
      lines: ["Sign the removal plan before removing EKS reader entries."],
    };
  }
  // The signed removal's effective time is encoded in its stable run ID, including after a restart.
  const initial = initialProgress(x.plan, {
    uninstall_id: x.uninstall_id,
    at: iso(ulidMs(x.uninstall_id)),
    decommission: x.decommission_in_force ? "in_force" : "owner_act",
  });
  const run = new Run(ports, initial);
  // Asked wherever something failed: a session that is over is why, and ends the run with that alone. Nothing more is
  // written, so no step reads as failed and the next run continues what stands.
  const over: Over = async (stop) => {
    const said = await ports.sessionEnded?.({ ...stop, plan: x.plan });
    return said
      ? {
          ok: false,
          code: raiseSetupRefusal("UNINSTALL_SESSION_EXPIRED", "APPROVED"),
          progress: run.progress,
          lines: [said],
        }
      : null;
  };
  const lost = async (stop: SessionStop, details: readonly string[] = []) =>
    (await over(stop)) ?? unwritten(run, details);
  const waitingStep = () => run.progress.steps.find((s) => s.status === "pending");
  if (!(await run.write({}, true))) {
    return (
      (await over({})) ?? {
        ok: false,
        code: raiseSetupRefusal("UNINSTALL_PROGRESS_UNWRITTEN", "APPROVED"),
        progress: null,
        lines: [
          ...run.writeFault,
          "The initial state-bucket progress write could not be confirmed. No removal step was started.",
        ],
      }
    );
  }
  // A removal that stops half way can take the hub and leave a stack that only the hub's signers could repair. So the
  // states are read before anything goes, on every run.
  const blocked = (await ports.blockedStacks?.()) ?? [];
  if (blocked.length > 0) {
    return (
      (await over({})) ?? {
        ok: false,
        code: raiseSetupRefusal("UNINSTALL_STEP_FAILED", "APPROVED"),
        progress: run.progress,
        lines: [...blocked, "This run deleted nothing.", `Then run \`${removalCommand()}\` again.`],
      }
    );
  }
  if (ports.signedReaderRetirement !== undefined) {
    try {
      await ports.signedReaderRetirement.remove(x.plan, x.uninstall_id);
    } catch {
      return {
        ok: false,
        code: raiseSetupRefusal("UNINSTALL_STEP_FAILED", "APPROVED"),
        progress: run.progress,
        lines: [
          "EKS reader removal could not be verified. Check the signed reader entry identities before continuing.",
        ],
      };
    }
  }
  const say = oncePerMinute(x.print, () => ports.now());
  const steps: ProgressStep[] = [];
  for (const step of x.plan.steps) {
    const stored = run.progress.steps[step.n - 1];
    const fresh = initial.steps[step.n - 1];
    if (!stored || !fresh) return unwritten(run);
    const receipt = ports.completedStep?.(step.n);
    const completed =
      stored.status === "done" || stored.status === "absent"
        ? stored.status
        : receipt
          ? receipt === "removed"
            ? "done"
            : "absent"
          : null;
    if (step.action !== "after_uninstall_proof" && completed) {
      if (!(await ports.verifyCompleted?.(step, completed).catch(() => false))) {
        return (
          (await over({})) ?? {
            ok: false,
            code: raiseSetupRefusal("UNINSTALL_STEP_FAILED", "APPROVED"),
            progress: null,
            lines: [`Could not verify completion of step ${step.n}. No further removal was started.`],
          }
        );
      }
      x.print?.([earlierStep({ ...stored, status: completed })]);
      steps.push({ ...fresh, status: completed });
    } else steps.push(fresh);
  }
  const next = steps.find((s) => s.status === "pending");
  if (x.continuing && next)
    x.print?.([continuingRemoval(next, steps.filter((s) => s.status === "done" || s.status === "absent").length)]);
  if (run.progress.observation > 0) return finalProof(run, ports, x, over);
  if (steps.some((s, i) => s.status !== run.progress.steps[i]?.status) || run.progress.state === "stopped") {
    if (!(await run.write({ state: "running", steps }))) return lost({});
  }
  const recordPhase = (input: PhaseReceiptInput) => {
    try {
      ports.recordReceipt?.(input);
    } catch {
      // Receipt write failure is handled separately; never fabricate completion or drop live state.
    }
  };
  const prepare = async (): Promise<UninstallResult | null> => {
    if (ports.freezeWriters) {
      const entryMs = ports.now();
      recordPhase({ phase: "R1", target: "writers", kind: "intent", entry_ms: entryMs, exit_ms: entryMs });
      const frozen = await ports.freezeWriters().catch(() => ({ failed: "RETIRE_WRITER_UNVERIFIED" }));
      if (typeof frozen === "object") {
        recordPhase({
          phase: "R1",
          target: "writers",
          kind: "unknown",
          entry_ms: entryMs,
          exit_ms: ports.now(),
          outcome: frozen.failed,
        });
        const ended = await over({});
        if (ended) return ended;
        const detail =
          "detail" in frozen && frozen.detail ? frozen.detail : "Check the Warden writers and run uninstall again.";
        const lines = [`${frozen.failed}: ${detail}`];
        if (frozen.failed === "RETIRE_ATTEMPT_LIVE" || frozen.failed === "RETIRE_ATTEMPT_REPLACED")
          return {
            ok: false,
            code: raiseSetupRefusal("UNINSTALL_STEP_FAILED", "APPROVED"),
            progress: run.progress,
            lines,
          };
        if (
          !(await run.write({
            state: "stopped",
            steps: run.progress.steps.map((s) => (s.status === "pending" ? { ...s, status: "not_started" } : s)),
          }))
        )
          return unwritten(run, lines);
        return {
          ok: false,
          code: raiseSetupRefusal("UNINSTALL_STEP_FAILED", "APPROVED"),
          progress: run.progress,
          lines,
        };
      }
      recordPhase({
        phase: "R1",
        target: "writers",
        kind: "verified",
        entry_ms: entryMs,
        exit_ms: ports.now(),
        outcome: frozen,
      });
    }
    if (ports.stopScannerSchedule) {
      const schedule = await ports.stopScannerSchedule().catch(() => ({ failed: "ScheduleNotRead" }));
      if (typeof schedule === "object") {
        const ended = await over({});
        if (ended) return ended;
        if (
          !(await run.write({
            state: "stopped",
            steps: run.progress.steps.map((s) => (s.status === "pending" ? { ...s, status: "not_started" } : s)),
          }))
        )
          return unwritten(run);
        return finish(run, false, "UNINSTALL_STEP_FAILED", [scannerScheduleUnverified(schedule.failed)]);
      }
      x.print?.([scannerScheduleResult(schedule === "absent")]);
    }
    try {
      if (ports.drainReceipts) {
        x.print?.([waitingForReceipts]);
        await withReminder(x.print, () => createReceipts, ports.drainReceipts.bind(ports));
        x.print?.([receiptsChecked]);
      }
    } catch (error) {
      if (error instanceof AttemptRefusal) return finish(run, false, "UNINSTALL_STEP_FAILED", [error.message]);
      const ended = await over({});
      if (ended) return ended;
      const saved = await run.write({
        state: "stopped",
        steps: run.progress.steps.map((s) => (s.status === "pending" ? { ...s, status: "not_started" } : s)),
      });
      return saved
        ? finish(run, false, "UNINSTALL_STEP_FAILED", [UNINSTALL_RECEIPTS_UNREAD])
        : unwritten(run, [UNINSTALL_RECEIPTS_UNREAD]);
    }
    return null;
  };
  let prepared = false;
  if (!ports.freezeWriters) {
    const stopped = await prepare();
    if (stopped) return stopped;
    prepared = true;
  }
  const queue = [...x.plan.steps];
  const deferredDns = new Set<number>();
  const deferredEcs = new Map<number, PlanStep>();
  let ecsResults: Map<PlanStep, StepRun> | undefined;
  for (const step of queue) {
    const at = run.progress.steps[step.n - 1];
    const retryingDns = deferredDns.delete(step.n);
    const retryingEcs = deferredEcs.has(step.n);
    if (at === undefined || at.status !== (retryingDns || retryingEcs ? "running" : "pending")) continue;
    const zone = step.action === "delete_retained" && step.kind === "AWS::Route53::HostedZone";
    const ecs = step.action === "delete_retained" && step.kind === "AWS::ECS::TaskDefinition";
    if (retryingEcs) {
      ecsResults ??= await waitForTaskDefinitions([...deferredEcs.values()], (row) => ports.run(row, "verifyEcs"), {
        now: () => ports.now(),
        sleep: ports.sleep,
        sessionEndsAt: ports.sessionEndsAt,
        removalEndsAt: ports.removalEndsAt?.(),
        print: x.print,
        signed: true,
      });
      // A sibling failed. Leave outstanding families for the failure's progress reset.
      if (!ecsResults.has(step)) continue;
      deferredEcs.delete(step.n);
    }
    const runStep = () => (zone || ecs ? ports.run(step, !retryingDns) : ports.run(step));
    if (step.action === "after_uninstall_proof") continue;
    // The organization's signed confirmation can detach its install guard. Do that before the AWS writer controls it protects.
    if (!prepared && step.action !== "confirm_decommission") {
      const stopped = await prepare();
      if (stopped) return stopped;
      prepared = true;
    }
    const notice = ports.takesNoticeTopic?.(step) ?? (step.action === "delete_stack" && step.target === NOTICE_STACK);
    // Defend's holds were read when the run planned; read again just before its stacks go, a new hold stops it here.
    if (ports.defendHolds !== undefined && deletesDefend(step, run.progress.steps, ports.groupedStacks)) {
      const held = await ports.defendHolds().catch(() => null);
      if (held === null || held.live_items > 0)
        return finish(run, false, "UNINSTALL_REFUSED", [
          defendHeldAgain(held?.live_items ?? null),
          ...(held ? holdInstructions(held.acts) : []),
        ]);
    }
    if (ports.defendReferences && deletesDefend(step, run.progress.steps, ports.groupedStacks)) {
      const references = await ports.defendReferences();
      if (references.length) return (await over({ next: at })) ?? finish(run, false, "UNINSTALL_REFUSED", references);
    }
    if (notice && !(await run.mail())) return lost({ next: at });
    // Nothing runs that the progress does not show running: a step the console cannot see is not started.
    if (!(await run.write({ steps: run.steps(step.n, "running") }))) return lost({ next: at });
    const grouped = step.action === "delete_stack" && ports.groupedStacks?.includes(step.target) === true;
    const group = grouped
      ? run.progress.steps.filter(
          (s) =>
            s.action === "delete_stack" &&
            ports.groupedStacks?.includes(s.target) &&
            (s.n === step.n || s.status === "pending"),
        )
      : [at];
    for (const row of group) x.print?.([startingStep(row, grouped)]);
    const ask = async (): Promise<StepRun> => {
      try {
        if (grouped && x.print) return await remindWhile(runStep, () => groupWaiting(ports, x.plan.steps, group), say);
        return await withReminder(
          x.print,
          () => group.map((s) => waitSubject(removalName(s.target), ports.stackStatus?.(s.target))).join(", "),
          runStep,
        );
      } catch (error) {
        if (error instanceof SetupWindowSessionEnded)
          return {
            failed: "RemovalSessionEnding",
            detail: "Refresh your AWS sign-in and run warden uninstall --wait to continue.",
          };
        if (error instanceof AwsCallError && error.httpStatus !== null) return { failed: error.code, awsError: error };
        return { failed: "AnswerLost" };
      }
    };
    const retire = step.action === "delete_stack" && step.by === "retire";
    const started = ports.now();
    let r = ecsResults?.get(step) ?? (await ask());
    let outcomes = retire ? await ports.stackOutcomes?.(x.plan.steps) : undefined;
    // While the only thing between the stacks step and its answer is a delete this removal started, it asks the
    // install service again, as a re-run of the uninstall does: same signed removal, same request, same checks. Once
    // the hub's own delete has begun the service cannot answer or take the progress (it folds the signed
    // records with the hub's role), so the run reads the hub's stack itself until it is gone.
    let waitEnd: string | undefined;
    const shown = new Set<number>();
    let deleting: readonly ProgressStep[] = [];
    // Where the run stands in this step, for a session that ends inside it.
    const here = (): SessionStop => {
      if (!grouped) return { running: [at] };
      if (deleting.length > 0) return { running: deleting, stacks: "deleting" };
      return { running: group.filter((row) => !shown.has(row.n)).slice(0, 1), stacks: "together" };
    };
    let waiting = undecided(r, outcomes, group);
    while (waiting !== null && !waiting.hubRemoved) {
      const now = ports.now();
      const ends = ports.removalEndsAt?.();
      if (ports.sleep === undefined || ports.askMs === undefined || ends == null) break;
      const names = waiting.deleting;
      deleting = group.filter((row) => names.includes(row.target));
      const hubDeleting = names.includes(NOTICE_STACK);
      const retryAt = waiting.retryAt;
      const askMs = ports.askMs;
      const limit = started + STACKS_WAIT_MS;
      const session = ports.sessionEndsAt ?? Infinity;
      // Ordinary progress polls can observe the session ending. Before waiting out a lease, reserve this session's own
      // work, the window's close. The service answers as its own role, and an ask the session ends inside is resumed.
      const wake =
        retryAt === undefined ? Math.min(now + ASK_AGAIN_MS, session) : retryAt > now ? retryAt : now + ASK_AGAIN_MS;
      const stopBefore = (at: number) => {
        if (retryAt !== undefined && at + sessionReserveMs() >= session) return "session";
        if (at + askMs >= ends) return stoppedWaitingWindow(ends);
        if (at + askMs >= limit) return stoppedWaitingAfter(STACKS_WAIT_MS);
        return undefined;
      };
      waitEnd = now >= session ? "session" : stopBefore(wake);
      if (waitEnd) break;
      // The write checks the window and the signed removal again before the next ask, as a re-run's first write does.
      if (!hubDeleting && !(await run.write({ steps: observedSoFar(run.progress.steps, outcomes) })))
        return lost(here());
      for (const row of group) {
        const seen = outcomes?.get(row.n);
        if ((seen === "done" || seen === "absent") && !shown.has(row.n)) {
          shown.add(row.n);
          x.print?.([endStep(row.n, seen)]);
        }
      }
      if (retryAt !== undefined)
        say(
          `Waiting for this removal's deployment window. Warden will check again at ${new Date(wake).toISOString()}.`,
        );
      else say(names.length ? stacksDeleting(names) : stillWaiting(INSTALL_SERVICE));
      const delay = wake - ports.now();
      if (delay > 0) await ports.sleep(delay);
      // A suspended machine may wake after the signed window or session has ended.
      const resumed = ports.now();
      waitEnd = resumed >= session ? "session" : stopBefore(resumed);
      if (waitEnd) break;
      if (!hubDeleting) r = await ask();
      outcomes = await ports.stackOutcomes?.(x.plan.steps);
      waiting = undecided(r, outcomes, group);
    }
    if (waitEnd === "session") {
      // Keep the step running for resume. An expiring session says nothing about the deletion's outcome.
      return (
        (await over(here())) ?? {
          ok: false,
          code: raiseSetupRefusal("UNINSTALL_SESSION_EXPIRED", "APPROVED"),
          progress: run.progress,
          lines: [
            "Your AWS session ends too soon for another check. Refresh your AWS sign-in and run warden uninstall --wait to continue.",
          ],
        }
      );
    }
    if (waiting?.hubRemoved) {
      // What was read removed is recorded where the progress lives once the hub is gone; the steps after it are the
      // after-hub resume's, which re-proves the approval, the window and each earlier step as a re-run does.
      if (!(await run.write({ steps: observedSoFar(run.progress.steps, outcomes) })))
        return lost({ next: waitingStep() });
      for (const row of group) {
        const seen = outcomes?.get(row.n);
        if ((seen === "done" || seen === "absent") && !shown.has(row.n)) x.print?.([endStep(row.n, seen)]);
      }
      return {
        ok: false,
        code: raiseSetupRefusal("UNINSTALL_AFTER_HUB", "APPROVED"),
        progress: run.progress,
        lines: [],
      };
    }
    if (ecs && !retryingEcs && typeof r === "object" && r.ecsPending) {
      deferredEcs.set(step.n, step);
      queue.push(step);
      x.print?.([ecsWaitLine(removalName(step.target))]);
      continue;
    }
    const failed = typeof r === "object" || [...(outcomes?.values() ?? [])].some((o) => o !== "done" && o !== "absent");
    const ended = failed ? await over(here()) : null;
    if (ended) return ended;
    // A retained zone can wait once its stack is gone. Final proof still needs the zone's outcome.
    if (zone && !retryingDns && typeof r === "object" && r.dnsPending) {
      deferredDns.add(step.n);
      queue.push(step);
      x.print?.([dnsWaitLine(removalName(step.target), r.detail, ports.removalEndsAt?.())]);
      continue;
    }
    const status = typeof r === "object" ? "failed" : r === "removed" ? "done" : "absent";
    const code =
      typeof r === "object" ? (/^[A-Za-z][A-Za-z0-9.]{1,63}$/.test(r.failed) ? r.failed : "Unknown") : undefined;
    const observed = run.steps(step.n, status, code).map((s) => {
      const result = outcomes?.get(s.n);
      if (result) {
        const { code: _code, ...row } = s;
        if (result === "done" || result === "absent" || result === "not_started") return { ...row, status: result };
        // A stack still deleting when the run stops waiting stands, as the program's last read of it shows.
        return { ...row, status: "failed" as const, code: result === "deleting" ? "StackStillPresent" : result };
      }
      return failed && (s.status === "pending" || deferredDns.has(s.n) || deferredEcs.has(s.n))
        ? { ...s, status: "not_started" as const }
        : s;
    });
    // The stack the service stopped at, never asked to delete (a refused window, a changed resource), carries its code.
    const stoppedAt =
      retire && code !== undefined && !group.some((row) => observed[row.n - 1]?.status === "failed")
        ? group.find((row) => observed[row.n - 1]?.status === "not_started")
        : undefined;
    const stoppedRow = stoppedAt && observed[stoppedAt.n - 1];
    if (stoppedRow) observed[stoppedRow.n - 1] = { ...stoppedRow, status: "failed", code };
    const handoverLines =
      typeof r === "object" && r.done?.length
        ? renderRemovalReport("R4", {
            path: "signed",
            handoverDone: r.done,
            authorizedNext: r.detail ?? null,
            command: removalCommand(),
          })
        : typeof r === "object" && r.detail
          ? r.detail.split("\n")
          : [];
    const details = [...handoverLines, ...(waitEnd ? [waitEnd] : [])];
    recordPhase({
      phase: typeof r === "object" && r.done?.length ? "R4" : "R3",
      target: `${step.action}:${step.target}`,
      kind: failed ? "unknown" : r === "absent" ? "absent" : "verified",
      entry_ms: started,
      exit_ms: ports.now(),
      outcome: typeof r === "object" ? r.failed : r,
      ...(typeof r === "object" && r.awsError !== undefined
        ? {
            before: stepLine(at),
            dependency: `${r.awsError.service}:${r.awsError.action}`,
            after: awsFailureFacts(stepLine(at), r.awsError).slice(2).join(" "),
          }
        : {}),
      ...(step.action === "delete_stack" && !failed
        ? { close_evidence: { verified_delete: true, verified_close: true } }
        : {}),
    });
    const written = await run.write({ steps: observed, ...(failed ? { state: "stopped" } : {}) });
    if (typeof r === "object" && r.awsError !== undefined) {
      const command = `\`${removalCommand()}\``;
      const lines = awsFailureLines(stepLine(at), r.awsError, {
        command: "uninstall",
        resume: command,
        remove: command,
        progress: progressWords({ ...run.progress, proof: null }).filter(
          (line) => !line.startsWith("Resolve any reported failure, then run "),
        ),
        conflict: [...progressWords({ ...run.progress, proof: null }), ...details],
      });
      if (!written || !(await run.mail(lines, false)))
        return {
          ok: false,
          code: raiseSetupRefusal("UNINSTALL_PROGRESS_UNWRITTEN", "APPROVED"),
          progress: run.conflict ? null : run.progress,
          lines: [...lines, ...run.writeFault, LAST_PROGRESS_UNCONFIRMED],
        };
      return { ok: false, code: raiseSetupRefusal("UNINSTALL_STEP_FAILED", "APPROVED"), progress: run.progress, lines };
    }
    if (!written) return lost(failed ? here() : { next: waitingStep() }, details);
    for (const row of group) {
      const result = observed[row.n - 1];
      if (result && result.status !== "pending" && !shown.has(row.n))
        x.print?.([endStep(row.n, result.status, result.code)]);
    }
    if (failed) {
      x.print?.([stoppedBeforeRemaining(observed.filter((row) => row.status === "not_started").length)]);
      if (!(await run.mail(details))) return lost(here(), details);
      return finish(run, false, "UNINSTALL_STEP_FAILED", details);
    }
  }
  if (!(await run.mail()) || !(await run.write({ state: "proving" }))) return lost({ next: waitingStep() });
  return finalProof(run, ports, x, over);
}

type Over = (stop: SessionStop) => Promise<UninstallResult | null>;

/**
 * What the stacks step waits for when only deletes this removal started stand between it and its answer: the stacks
 * still deleting under this removal's token, or the hub's stack read removed (the after-hub resume then goes on). Null
 * when it waits no more: the service decided, or a stack failed or cannot be attributed.
 */
function undecided(
  r: StepRun,
  seen: ReadonlyMap<number, StackObservation> | undefined,
  group: readonly ProgressStep[],
): { readonly deleting: readonly string[]; readonly hubRemoved: boolean; readonly retryAt?: number } | null {
  if (typeof r !== "object") return null;
  const settling = r.failed === "RetireWindowSettling" && r.retryAt !== undefined && Number.isSafeInteger(r.retryAt);
  if (!settling && !UNDECIDED.has(r.failed)) return null;
  const rows = group.map((row) => ({ row, o: seen?.get(row.n) }));
  if (rows.some(({ o }) => o !== "done" && o !== "absent" && o !== "deleting" && o !== "not_started")) return null;
  if (rows.some(({ row, o }) => row.target === NOTICE_STACK && o === "done")) return { deleting: [], hubRemoved: true };
  const deleting = rows.filter(({ o }) => o === "deleting").map(({ row }) => row.target);
  // Its last deletion may have finished before the verified lease expires. The next stack still needs a handoff.
  if (settling && r.retryAt !== undefined) return { deleting, hubRemoved: false, retryAt: r.retryAt };
  // A bounded batch may have no deletion in flight. Continue only after re-reading the
  // approved stacks, through the same session, signed-removal and overall wait limits.
  const paused = r.failed === "RetireBatchPaused" && rows.some(({ o }) => o === "not_started");
  return paused || deleting.length > 0 ? { deleting, hubRemoved: false } : null;
}

/** The progress with each stack read removed recorded done or absent, and each still deleting recorded running. */
function observedSoFar(steps: readonly ProgressStep[], seen: ReadonlyMap<number, StackObservation> | undefined) {
  return steps.map((s) => {
    const o = seen?.get(s.n);
    if (o === "done" || o === "absent") return { ...s, status: o };
    return o === "deleting" ? { ...s, status: "running" as const } : s;
  });
}

/** The waiting line of the stacks step: the stacks deleting under this removal now, or the service when none is. */
async function groupWaiting(ports: UninstallPorts, steps: readonly PlanStep[], group: readonly ProgressStep[]) {
  const seen = await ports.stackOutcomes?.(steps);
  const deleting = group.filter((row) => seen?.get(row.n) === "deleting").map((row) => row.target);
  return deleting.length > 0 ? stacksDeleting(deleting) : stillWaiting(INSTALL_SERVICE);
}

/**
 * The final search by itself: it only reads. Null when the tagged resources could not be read at all. Policies are read
 * once nothing else is open, and policies nobody could read are never a finished uninstall.
 */
export async function finalSearch(
  ports: Pick<UninstallPorts, "tagSearch" | "signedReaderRetirement" | "administratorGroups" | "organizationState">,
  x: Pick<UninstallInput, "plan" | "inventory" | "uninstall_id" | "print">,
) {
  const tagged = parseLeft(
    await withReminder(
      x.print,
      () => finalTagSearch,
      () => ports.tagSearch().catch(() => null),
    ),
  );
  const readers =
    ports.signedReaderRetirement === undefined
      ? []
      : parseLeft(await ports.signedReaderRetirement.survivors(x.plan, x.uninstall_id).catch(() => null));
  if (tagged === null || readers === null) return null;
  const left = [...new Map([...tagged, ...readers].map((entry) => [entry.arn, entry])).values()];
  const hub = x.plan.steps.find((s) => s.action === "delete_stack" && s.target === "wardensec-hub");
  const groups = await administratorGroupsFor(left, ports.administratorGroups);
  const found = afterUninstallOf(left, x.inventory, hub?.id, x.plan, groups);
  const strays = found.stray.length;
  const organization =
    strays + found.unread.length === 0
      ? await ports.organizationState?.().catch((): OrganizationState => ({ state: "unread" }))
      : undefined;
  // Only a resource read as standing is recorded as one that should not be there. What nobody could read leaves the
  // check without a result: neither passed nor failed.
  const unread = strays === 0 && (found.unread.length > 0 || organization?.state === "unread");
  return {
    found,
    strays,
    unread,
    organization,
    open: strays + found.unread.length > 0 || organization?.state === "unread",
    lines: searchLines(found, unread ? TAG_SEARCH : undefined),
  };
}

async function finalProof(run: Run, ports: UninstallPorts, x: UninstallInput, over: Over): Promise<UninstallResult> {
  const proofStep = x.plan.steps.find((s) => s.action === "after_uninstall_proof");
  const here: SessionStop = proofStep ? { running: [proofStep] } : {};
  if (proofStep) x.print?.([startingStep({ ...proofStep, status: "running" })]);
  for (let attempt = 0; attempt < 8; attempt++) {
    const observation = run.progress.observation + 1;
    const result = await finalSearch(ports, x);
    if (result === null) {
      const ended = await over(here);
      if (ended) return ended;
      if (
        !(await run.write({
          state: "proof_not_read",
          observation,
          proof: null,
          ...(proofStep ? { steps: run.steps(proofStep.n, "pending") } : {}),
        }))
      ) {
        if (run.conflict && attempt < 7 && (await run.write({}, true))) continue;
        return (await over(here)) ?? unwritten(run);
      }
      if (proofStep) x.print?.([endStep(proofStep.n, "pending")]);
      return finish(run, false, "UNINSTALL_PROOF_NOT_READ");
    }
    const { found, strays, unread, organization, lines: search } = result;
    // What could not be read after the session ended is not a finding.
    const ended = result.open ? await over(here) : null;
    if (ended) return ended;
    const status = unread ? "pending" : strays > 0 ? "failed" : "done";
    if (
      !(await run.write({
        state: unread ? "proof_not_read" : strays > 0 ? "proof_failed" : "done",
        observation,
        proof: unread ? null : { left: found.left.length, stray: strays },
        ...(proofStep === undefined ? {} : { steps: run.steps(proofStep.n, status) }),
      }))
    ) {
      if (run.conflict && attempt < 7 && (await run.write({}, true))) continue;
      return (await over(here)) ?? unwritten(run, search);
    }
    if (proofStep)
      x.print?.([
        strays + found.unread.length > 0 ? proofStrays(proofStep.n, strays === 0) : endStep(proofStep.n, status),
      ]);
    const lines = [...search, ...searchScopeLines(x.inventory)];
    if (unread)
      return {
        ...incomplete(run, "UNINSTALL_PROOF_NOT_READ", [
          ...lines,
          ...(organization === undefined ? [] : organizationEndLines(organization)),
        ]),
        search: found,
        ...(organization === undefined ? {} : { organization }),
      };
    const stays = found.records.flatMap((l) =>
      l.record?.until === undefined ? [] : [scheduledStays(fence(l.arn), `${l.account}/${l.region}`, l.record.until)],
    );
    return {
      ...finish(run, strays === 0, strays === 0 ? null : "UNINSTALL_PROOF_FAILED", lines),
      stays,
      search: found,
      ...(organization === undefined ? {} : { organization }),
    };
  }
  return unwritten(run);
}

/** What the final search found: its count, then what should not be there, what could not be checked, and AWS's records. */
function searchLines(a: AfterUninstall, label?: string): string[] {
  const at = (l: Left) => `${l.account}/${fence(l.region)} ${fence(l.arn)}`;
  const shortened = (shown: number, all: number) => (all <= shown ? [] : [`Showing the first ${shown} of ${all}.`]);
  return [
    afterUninstallLine(a, label),
    ...(a.stale.length === 0 ? [] : [`${a.stale.length} stale tag entries confirmed absent by direct reads.`]),
    ...(a.stray.length <= 5 ? [] : [`${a.stray.length} resources remained. Showing the first 5.`]),
    ...a.stray.slice(0, 5).map((l) => `Left: ${at(l)}`),
    ...a.unread.slice(0, 10).map((l) => `Could not be checked: ${at(l)}: ${uncheckedWords(l.unread ?? "")}`),
    ...shortened(10, a.unread.length),
    ...a.custody.map((l) => `Not verified: ${at(l)}: ${custodyWords(l.unread ?? "")}`),
    ...(a.administrator.length === 0 ? [] : [ADMINISTRATOR_GROUPS]),
    ...a.administrator.map((l) => `  ${at(l)}`),
    ...(a.records.length === 0 ? [] : [AWS_RECORDS]),
    ...a.records.slice(0, 20).map((l) => `  ${at(l)}: ${recordWords(l.record?.state ?? "", l.record?.until)}`),
    ...shortened(20, a.records.length),
  ];
}

/** An ARN from the estate, fenced: printed as data, never as Warden's words. */
function fence(arn: string): string {
  return `‹${[...redactString(arn.slice(0, 2048)).slice(0, 256)].map((c) => (/[\p{L}\p{N}._:/@+=-]/u.test(c) ? c : "?")).join("")}›`;
}

function refusalLines(x: UninstallInput): string[] {
  if (x.plan.refusal === "INVENTORY_INCOMPLETE") return [inventoryIncompleteWords(x.inventory)];
  return x.plan.refusal === "DEFEND_ITEMS_LIVE"
    ? ["Undo everything Defend is holding first.", ...holdInstructions(x.plan.held_acts)]
    : ["Warden could not read what Defend is holding. Nothing starts until it can."];
}

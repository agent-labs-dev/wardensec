import type { BootstrapWindowState } from "../gate/mode.js";
import { type RowId, rowAvailableOn } from "../install/checks/types.js";
import { DELEGATION_TTL_SECONDS } from "../install/dns-records.js";
import { exitCodeForStopClass, STOP_CLASSES } from "../model/exit.js";
import type { JsonValue } from "../model/primitives.js";
import { shortCommand } from "../release/command.js";
import { withCloseRefusalNotice } from "./a06c.js";
import { setupBootstrapLine } from "./a11.js";
import { ACT } from "./act-record.js";
import { isDeferredAlertReadReason } from "./alert-routes.js";
import { FIRST_SIGN_IN_MAIL, FIRST_SIGN_IN_WAIT } from "./card.js";
import type { BoundCatalogue } from "./catalogue.js";
import type { ChangeRow } from "./changeset.js";
import { checkWords, type DeferredState, deferredNotice, deferredRowsFor } from "./deferred-words.js";
import { type DnsHandoffState, renderDnsHandoff } from "./dns-handoff.js";
import { GO_TERMINAL_WORDS, goStopped } from "./go-output.js";
import { type PlanAct, type WholePlan, wholePlanSha256 } from "./go-plan.js";
import { goStepLabel, goStepWords } from "./go-summary.js";
import { formatSetupRefusal, raiseSetupRefusal } from "./refusal.js";
import { regionalAuditStop } from "./regional-audit-run.js";
import { remainingMarginForStep, type StepBudget } from "./session-budget.js";
import type { SetupStop } from "./stop-screen.js";
import { creationDifferences } from "./template-intent.js";
import { CLOSE_READBACK_MS } from "./time-estimate.js";

export { deferredRowsFor } from "./deferred-words.js";
export {
  buildWholePlan,
  CLOSE,
  ECS_CLOSE,
  GO_ACTS,
  GO_RESUME_EXIT,
  installEstimateMinutes,
  type PlanAct,
  type PlanInput,
  setupTimes,
  signerZipOf,
  typedFor,
  typedKeys,
  type WholePlan,
  wholePlanSha256,
} from "./go-plan.js";
export { derivationRule, outputOf } from "./go-rules.js";
export {
  GO_STEP_WORDS,
  GO_UNDONE_WORDS,
  goStepLabel,
  goStepWords,
  goSummaryLines as administratorPlanLines,
  type PlanView,
  plansUnusedAccessAnalyzer,
  r9OpenLine,
  SUMMARY_FILE_ONLY,
  SUMMARY_SHOWN,
  type SummaryFacts,
} from "./go-summary.js";
export { approvalAdvice, approvalQuestion, goSummaryLines, showGoPlan, wholePlanLines } from "./plan-summary.js";

export type GoStart =
  | { readonly kind: "plan" }
  | { readonly kind: "draw" }
  | { readonly kind: "refuse"; readonly why: string };

/** Undrawn words are drawn to the private words file, at a terminal or without one; a hash never draws. */
export function goStart(i: {
  readonly drawn: boolean;
  readonly atTerminal: boolean;
  readonly planSha: boolean;
}): GoStart {
  if (i.drawn) return { kind: "plan" };
  if (i.planSha) return { kind: "refuse", why: GO_TERMINAL_WORDS.drawBeforeHash };
  return { kind: "draw" };
}

export interface GoView {
  readonly template_sha256?: string | undefined;
  readonly parameters?: Readonly<Record<string, string>> | undefined;
  readonly changes?: JsonValue | undefined;
  readonly creation?: readonly ChangeRow[] | undefined;
}

const show = (value: string): string => (value === "" ? "(empty)" : value);

export function stackDrift(
  act: Pick<PlanAct, "id" | "template_sha256" | "committed" | "derived" | "creation">,
  view: GoView,
  outputs: ReadonlyMap<string, string>,
  outputFor: (source: string) => { stack: string; output: string } | null,
): string[] {
  const lines: string[] = [];
  const live = view.parameters ?? {};
  if (act.creation !== undefined) {
    const differences = creationDifferences(act.creation, view.creation ?? []);
    if (view.creation === undefined || differences.length > 0)
      lines.push(
        `  ${act.id}  ${differences.join(", ") || "resource list unread"}. Read the setup plan again before approving.`,
      );
  }
  if (act.template_sha256 !== undefined && view.template_sha256 !== act.template_sha256) {
    lines.push(`  ${act.id}  template: approved ${act.template_sha256}, now ${view.template_sha256 ?? "unread"}`);
  }
  for (const [name, want] of Object.entries(act.committed)) {
    const got = live[name];
    if (got !== want) {
      lines.push(`  ${act.id}  ${name}: approved ${show(want)}, now ${got === undefined ? "absent" : show(got)}`);
    }
  }
  const named = new Set([...Object.keys(act.committed), ...act.derived.map((d) => d.name)]);
  for (const name of Object.keys(live).sort()) {
    if (!named.has(name))
      lines.push(`  ${act.id}  ${name}: now ${show(live[name] ?? "")}, which the plan does not name`);
  }
  for (const d of act.derived) {
    const rule = d.source === undefined ? null : outputFor(d.source);
    if (rule === null) continue;
    const want = outputs.get(`${rule.stack}.${rule.output}`);
    const got = live[d.name];
    if (want === undefined || got !== want) {
      lines.push(
        `  ${act.id}  ${d.name}: the plan takes it from ${rule.stack} ${rule.output} (${want === undefined ? "unread" : show(want)}), now ${got === undefined ? "absent" : show(got)}`,
      );
    }
  }
  return lines;
}

export function performedDrift(act: PlanAct, live: Readonly<Record<string, string>>): string[] {
  return Object.entries(act.committed)
    .filter(([name, want]) => live[name] !== want)
    .map(([name, want]) => `  ${act.id}  ${name}: approved ${show(want)}, now ${show(live[name] ?? "absent")}`);
}

export interface GoStep {
  readonly code: number;
  readonly drift?: readonly string[];
  readonly stop?: SetupStop;
}

export interface GoPort {
  heldSession?: Pick<import("./held-session.js").SetupHeldSession, "park" | "finish"> & { readonly active?: boolean };
  catalogue: BoundCatalogue;
  reason?(id: string): string | undefined;
  /** When R9 holds the cluster step only on the controller's Deny: the role, the stack's statement and the resume line. */
  controllerDeny?(): Promise<ControllerDeny | null>;
  watcherRepair?: () => Promise<boolean>;
  states(verifying?: string): Promise<ReadonlyMap<string, "done" | "executed" | "skipped" | "pending">>;
  apply(act: PlanAct): Promise<GoStep>;
  prepareAddress?(act: PlanAct): Promise<void>;
  /**
   * A read-only prefetch for a later act, run beside the current act's apply. It must submit nothing and hold no
   * deploy window: stack writes stay serial, in plan order. A refused prefetch is dropped and the act reads again
   * for itself when its turn comes.
   */
  prefetch?(act: PlanAct): Promise<void>;
  /**
   * The first read-only finding read, started as soon as the hub act is applied (its roles exist, whether its
   * row reads done or still waits as executed) and overlapped with the acts that follow, so it never delays
   * the deploy act. It must write nothing in the account.
   */
  earlyFinding?(): Promise<EarlyFindingRead>;
  /**
   * The alert route's observed state, read beside the early count. Reporting waits only a short bound for
   * it, so a slow mail read can never push the count's line behind the deploy act.
   */
  earlyMail?(): Promise<EarlyMailState>;
  delegate(act: PlanAct): Promise<boolean>;
  dnsHandoff?(): DnsHandoffState | null;
  /** After an act: true goes on; false or a number ends the run; a stop ends it through the run's own stop screen. */
  after?(act: PlanAct): Promise<boolean | number | SetupStop>;
  /**
   * A checkpoint before an act that has not run: true goes on; a stop ends the run through its own stop screen;
   * "session" ends it as the session's end does (renewed first when it can be), so a fresh session waits again.
   */
  before?(act: PlanAct): Promise<true | "session" | SetupStop>;
  freshLine(): Promise<string>;
  approvedLine?: string;
  sessionEnded?(neededMs?: number): number | Promise<number>;
  /**
   * The checkpoint renewal (session-renew.ts): "renewed" continues this run; a number is the run's exit, its stop
   * printed; "unavailable" stops as the session's end does.
   */
  renew?(neededMs: number): Promise<"renewed" | "unavailable" | number>;
  /**
   * At a checkpoint with no window held: the exit that takes a fresh session early, when that costs no prompt and this
   * one is past half its life or short of the step's need. Null goes on with the session as it is.
   */
  renewEarly?(neededMs: number): number | null;
  approvalRefusal?(): string | null;
  notice?(id: string, row: RowId, state: DeferredState, lines: readonly string[]): void;
  progress?: {
    say?(text: string): void;
    begin(label: string): void;
    done(complete?: boolean, word?: "applied" | "done"): void;
  };
  remainingMs(): number | null;
  readonly boundSession?: "bootstrap" | "installer";
  readonly showStepIds?: boolean;
  stop?(issue: SetupStop): Promise<number>;
  resumed?(inPlace: number): void;
  /** Optional health lines (restarting services / active alarms) appended to stop cards. */
  stopHealth?(): Promise<readonly string[]>;
  bootstrapState?(): BootstrapWindowState | null;
  stopDeadlines?(): readonly string[];
  sleep(ms: number): Promise<void>;
  say(lines: readonly string[]): void;
  /** Lines for the person's screen in normal output, not only the run log. The early read reports here. */
  announce?(lines: readonly string[]): void;
  fail(lines: readonly string[]): void;
}

/**
 * The first read-only read's result: of the security checks setup actually executed and read, how many
 * found a problem and how many were read in all. A null count is an unread read, never a clean account.
 */
export interface EarlyFindingRead {
  readonly count: number | null;
  readonly checked?: number;
  /** Explicitly no security check was attempted yet, distinct from an attempted read that could not be read. */
  readonly unstarted?: boolean;
}

export type EarlyMailState = "sent" | "ready" | "pending" | "not-ready" | "failed";

/**
 * The early count from checklist row results: one finding per security row that read a problem, among the
 * security rows actually read. Prerequisite rows are never security checks, and when no security row was
 * read the count is unread, never zero.
 */
export function earlySecurityCount(
  results: Iterable<{ readonly id: string; readonly status: string }>,
  securityRowIds: ReadonlySet<string>,
): EarlyFindingRead {
  const byRow = new Map<string, string>();
  for (const result of results) {
    if (securityRowIds.has(result.id) && !byRow.has(result.id)) byRow.set(result.id, result.status);
  }
  let checked = 0;
  let problems = 0;
  for (const status of byRow.values()) {
    if (status === "waiting" || status === "unavailable") continue;
    checked += 1;
    if (status === "problem") problems += 1;
  }
  // No security row was attempted at all is the unstarted case. A row that was attempted but is waiting
  // or unavailable was read and could not be counted: it never earns the unstarted signal.
  return checked === 0
    ? { count: null, checked, ...(byRow.size === 0 ? { unstarted: true } : {}) }
    : { count: problems, checked };
}

const EARLY_MAIL_WORDS: Readonly<Record<EarlyMailState, string>> = {
  sent: "One mail with this count was sent to the alert address.",
  ready: "The alert address is confirmed and ready for the first scan's mail.",
  pending: "Mail is waiting for the alert address to be confirmed.",
  "not-ready": "No mail was sent yet, because the alert route is not ready.",
  failed: "Alert route unread; mail readiness is unknown. The count above still stands.",
};

function readableCount(read: EarlyFindingRead | null): read is { count: number; checked: number } {
  return (
    read !== null &&
    read.count !== null &&
    Number.isInteger(read.count) &&
    read.count >= 0 &&
    read.checked !== undefined &&
    Number.isInteger(read.checked) &&
    read.checked > 0 &&
    read.count <= read.checked
  );
}

/**
 * What setup prints for the early read. An unread or malformed count says so; it never reads as no
 * findings. With no mail state yet, only the count line: the mail line follows when its read lands.
 */
export function earlyFindingLines(read: EarlyFindingRead | null, mail?: EarlyMailState): string[] {
  // Only the explicit unstarted signal says the scanner has not started. A null count with nothing
  // checked but no such signal is an attempted read that could not be read, and says so below.
  if (read !== null && read.unstarted === true && read.count === null && read.checked === 0)
    return [
      "First read-only check: no security check has run yet, because the scanner has not started; the full scan runs after launch.",
    ];
  if (!readableCount(read))
    return ["First read-only check: not available this early in setup. The full scan runs after install."];
  const countLine = `First read-only check: ${read.count} of ${read.checked} security checks found a problem. Full scan next.`;
  return mail === undefined ? [countLine] : [countLine, EARLY_MAIL_WORDS[mail] ?? EARLY_MAIL_WORDS["not-ready"]];
}

/** The mail line on its own, for when the alert-route read lands after the count already printed. */
export function earlyMailLine(mail: EarlyMailState): string {
  return EARLY_MAIL_WORDS[mail] ?? EARLY_MAIL_WORDS["not-ready"];
}

/** How long an optional warm may hold an apply's result, and how long the early read may run from its trigger. */
export const PREFETCH_WAIT_MS = 5_000;
export const EARLY_READ_MS = 30_000;

const TIMED_OUT = Symbol("timed-out");

/** A hook call that can neither throw nor reject into the run: both forms of failure become the fallback. */
function safeHook<T>(call: () => Promise<T>, fallback: T): Promise<T> {
  try {
    return Promise.resolve(call()).catch(() => fallback);
  } catch {
    return Promise.resolve(fallback);
  }
}

/** The hook's answer, or TIMED_OUT when the run's own clock passes the bound first. */
function boundedHook<T>(
  call: () => Promise<T>,
  fallback: T,
  ms: number,
  sleep: (ms: number) => Promise<void>,
): Promise<T | typeof TIMED_OUT> {
  return Promise.race<T | typeof TIMED_OUT>([
    safeHook(call, fallback),
    safeHook<typeof TIMED_OUT>(async () => {
      await sleep(ms);
      return TIMED_OUT;
    }, TIMED_OUT),
  ]);
}

/**
 * The next act a read-only prefetch may warm while the act at `at` applies, or undefined. A prefetch never warms
 * a delegation or close act, or an act that already read done or skipped. It may warm a deploy-window act,
 * because the warm is a read that submits nothing and holds no window, exactly as the address template read
 * already does; every submission still waits for its own turn, serially, inside its own window.
 */
export function prefetchTarget(
  plan: Pick<WholePlan, "acts">,
  at: number,
  states: ReadonlyMap<string, string>,
): PlanAct | undefined {
  const next = plan.acts[at + 1];
  if (next === undefined) return undefined;
  if (next.does === "delegation" || next.does === "close") return undefined;
  const state = states.get(next.id);
  if (state === "done" || state === "skipped") return undefined;
  return next;
}

export interface ControllerDeny {
  readonly roleArn: string;
  /** The console stack's ControllerDenyStatement output: the statements, comma-separated, without the brackets. */
  readonly statement: string;
  readonly resume: string;
}

export const CONTROLLER_DENY_POLICY = "wardensec-keep-off-edge";

/** What the cluster administrator attaches, filled in from the console stack, or null when it does not parse. */
export function controllerDenyLines(deny: ControllerDeny): string[] | null {
  let statements: unknown;
  try {
    statements = JSON.parse(`[${deny.statement}]`);
  } catch {
    return null;
  }
  if (!Array.isArray(statements) || statements.length === 0) return null;
  const role = deny.roleArn.split("/").pop() ?? "";
  if (role === "") return null;
  const policy = { Version: "2012-10-17", Statement: statements };
  return [
    formatSetupRefusal(
      "GO_CONTROLLER_DENY_MISSING",
      "APPROVED",
      `The console endpoint is up, but the load balancer controller's role ${role} may still edit Warden's console listener rules (R9: ModifyRule allowed). Setup stops here until IAM reads the Deny; A10b (the load balancer's deletion protection) and A11 have not run.`,
    ),
    `Ask whoever administers ${deny.roleArn} to attach this policy to it:`,
    JSON.stringify(policy, null, 2),
    "For example, with that administrator's AWS session:",
    `aws iam put-role-policy --role-name ${role} --policy-name ${CONTROLLER_DENY_POLICY} --policy-document '${JSON.stringify(policy)}'`,
    "After IAM reads the policy, the approved plan continues at A10b.",
    "Next:",
    `  ${deny.resume}`,
  ];
}

export type GoEnd =
  | { state: "finished"; done: number }
  | { state: "resume"; after: string }
  | { state: "stopped"; code: number };

const OK = 0;
const FAILED = 1;
const SETTLE_POLL_MS = 5_000;
const REPLANNED = 65;

/** Whether a still-pending early read may still print: only while its run is open and unfinished. */
interface EarlyGate {
  silenced: boolean;
}

export async function runGo(
  port: GoPort,
  plan: WholePlan,
  budget: (act: PlanAct) => StepBudget | number,
): Promise<GoEnd> {
  const gate: EarlyGate = { silenced: false };
  let finished = false;
  try {
    const end = await runGoBody(port, plan, budget, gate);
    finished = end.state === "finished";
    return end;
  } finally {
    // Every exit but a finished run silences a pending early read, whichever path the run took — a return, a
    // resume handoff, or a thrown callback — so its lines can never land after the run is over.
    if (!finished) gate.silenced = true;
  }
}

async function runGoBody(
  port: GoPort,
  plan: WholePlan,
  budget: (act: PlanAct) => StepBudget | number,
  gate: EarlyGate,
): Promise<GoEnd> {
  const hosting = plan.acts.some((act) => act.id === "A05e") ? "ecs" : "eks";
  const deferredSetupRows = deferredRowsFor(port.catalogue, plan.acts);
  const completed = new Set<string>();
  // A close failure still stops the run. Deliver the original diagnostic first,
  // including a step's exact refusal and any session or approval deadline.
  const finishForStop = async (cause: unknown, render: () => Promise<GoEnd>): Promise<GoEnd> => {
    gate.silenced = true;
    let end: GoEnd;
    try {
      await port.heldSession?.finish(cause);
    } finally {
      end = await render();
    }
    return end;
  };
  const stop = (issue: SetupStop, exit?: number) =>
    finishForStop(issue, async () => {
      const deadlines =
        port.stopDeadlines?.() ?? (port.bootstrapState ? [setupBootstrapLine(port.bootstrapState())] : []);
      const withDeadlines = deadlines.length ? { ...issue, detail: [...(issue.detail ?? []), ...deadlines] } : issue;
      if (port.stop === undefined) {
        const rendered = goStopped(port.fail, withDeadlines);
        return exit === undefined ? rendered : { ...rendered, code: exit };
      }
      const delivered = await port.stop(withDeadlines);
      return { state: "stopped", code: exit ?? delivered };
    });
  const stoppedSession = (neededMs = 0) =>
    finishForStop({ neededMs, refusal: port.approvalRefusal?.() }, async () => {
      const refusal = port.approvalRefusal?.();
      if (refusal) {
        port.fail([refusal]);
        return { state: "stopped", code: REPLANNED };
      }
      return { state: "stopped", code: (await port.sessionEnded?.(neededMs)) ?? FAILED };
    });
  const expired = () =>
    !!port.approvalRefusal?.() || (port.sessionEnded !== undefined && (port.remainingMs() ?? Infinity) <= 0);
  // A checkpoint that answered false has printed its own lines. The run still ends on one screen that says why.
  const stoppedAfter = async (act: PlanAct): Promise<GoEnd> => {
    if (expired()) return stoppedSession();
    const regional = act.id === ACT.hub && !!plan.regional_audit?.regions.length;
    const resume = port.approvedLine ?? shortCommand("setup", "go", ["--plan-sha", wholePlanSha256(plan)]);
    const issue = regional ? regionalAuditStop(plan.regional_audit, { fresh: await port.freshLine(), resume }) : null;
    return stop(
      issue ?? {
        code: raiseSetupRefusal("COMMAND_FAILED", "APPROVED"),
        cause: `${goStepLabel(plan, act)} is in place, but ${regional ? "regional forwarding" : "its follow-up check"} did not finish. The lines above say what to fix.`,
        ...(regional ? {} : { next: resume }),
      },
    );
  };
  if (expired()) return stoppedSession();
  let states = await port.states();
  if (expired()) return stoppedSession();
  for (const id of ["A00", "A01"]) {
    if (states.get(id) === "done") continue;
    return stop({
      code: raiseSetupRefusal("GO_PREREQUISITE", "APPROVED"),
      cause: `${id} has not verified. Review the setup plan before resuming.`,
      next: shortCommand("setup", "plan"),
    });
  }
  if (port.boundSession === "bootstrap" && states.get("A02") === "done") {
    return { state: "resume", after: "A02" };
  }
  const inPlace = plan.acts.filter(({ id }) => states.get(id) === "done" || states.get(id) === "executed").length;
  if (port.resumed) port.resumed(inPlace);
  else if (port.boundSession === "installer")
    port.say([`${inPlace} of ${plan.acts.length} steps are already in place.`]);
  const verbose = port.showStepIds === true;
  const lastNotice = new Map<string, DeferredState>();
  const notice = (id: string, row: RowId, state: DeferredState) => {
    if (lastNotice.get(id) === state) return;
    lastNotice.set(id, state);
    const lines = state === "confirmed" ? [] : [deferredNotice(hosting, row, state, verbose)];
    if (port.notice) port.notice(id, row, state, lines);
    else if (lines.length) port.say(lines);
  };
  let repairWatchers = false;
  let earlyFinding: Promise<void> | undefined;
  let earlyReported = false;
  const startEarlyFinding = (): void => {
    if (earlyFinding !== undefined || port.earlyFinding === undefined) return;
    const read = port.earlyFinding;
    const mailRead = port.earlyMail;
    // The mail state is read beside the count but never awaited by it: the count line prints as soon as the
    // count lands (with the mail line if that read already settled, alone until it does), so a slow
    // alert-route read can never push the count behind the deploy act.
    let mailState: EarlyMailState | undefined;
    let mailPrinted = false;
    const print = (lines: readonly string[]): void => {
      if (port.announce) port.announce(lines);
      else port.say(lines);
    };
    if (mailRead !== undefined) {
      void safeHook(() => mailRead(), "failed" as EarlyMailState).then((mail) => {
        mailState = mail;
        if (!earlyReported || mailPrinted || gate.silenced || expired()) return;
        mailPrinted = true;
        print([earlyMailLine(mail)]);
      });
    }
    earlyFinding = boundedHook(
      () => read(),
      { count: null } as EarlyFindingRead,
      EARLY_READ_MS,
      (ms) => port.sleep(ms),
    ).then((out) => {
      const read = out === TIMED_OUT ? null : out;
      const readable = readableCount(read);
      if (earlyReported || gate.silenced || expired()) return;
      earlyReported = true;
      mailPrinted = mailState !== undefined || !readable;
      const lines = earlyFindingLines(read, mailState);
      if (readable || (read?.unstarted && read.count === null && read.checked === 0)) print(lines);
      else port.say(lines);
    });
  };
  const pagerPendingOnly = (id: string, row: RowId): boolean =>
    id === ACT.watchers &&
    row === "R6" &&
    states.get(id) === "executed" &&
    isDeferredAlertReadReason(port.reason?.(id) ?? "");
  const unverifiedDeferredRows = async (): Promise<number | null> => {
    for (const { id } of plan.acts) {
      const row = deferredSetupRows.get(id);
      if (!row || (id === "A07" && repairWatchers)) continue;
      if (!rowAvailableOn(hosting, row) && states.get(id) === "executed") {
        if (!completed.has(id)) notice(id, row, "unavailable");
      } else if (pagerPendingOnly(id, row)) {
        // Alert delivery is read back separately at close; pending confirmation or unread SNS does not block Watch.
      } else if (states.get(id) !== "done") {
        const deny = id === ACT.cluster && row === "R9" ? await port.controllerDeny?.() : null;
        const remedy = deny ? controllerDenyLines(deny) : null;
        if (remedy !== null) {
          port.fail(remedy);
          return exitCodeForStopClass(STOP_CLASSES.GO_CONTROLLER_DENY_MISSING);
        }
        port.fail([
          verbose
            ? `${id}: ${row} has not verified this step. ${port.reason?.(id) ?? "Check the setup plan, then resume."}`
            : `${checkWords(hosting, row)} is still pending. Read the setup plan before resuming.`,
        ]);
        return FAILED;
      }
      if (states.get(id) === "done") notice(id, row, "confirmed");
      completed.add(id);
    }
    return null;
  };
  for (const [at, act] of plan.acts.entries()) {
    if (
      (act.id === "A07" || (at === 0 && states.get("A10") === "done")) &&
      states.get("A07") === "executed" &&
      port.watcherRepair
    ) {
      try {
        repairWatchers = await port.watcherRepair();
      } catch (error) {
        port.fail([error instanceof Error ? error.message : "A07 watcher inventory unread. Resume setup."]);
        return { state: "stopped", code: FAILED };
      }
    }
    if (completed.has("A10") && states.get("A10") !== "done") {
      port.fail([port.reason?.("A10") ?? "The console endpoint is no longer verified."]);
      return { state: "stopped", code: FAILED };
    }
    if (states.get("A10") === "done") {
      const code = await unverifiedDeferredRows();
      if (code !== null) return { state: "stopped", code };
    }
    const state = states.get(act.id);
    const settles = act.id === "A11" || act.id === "A11e" || act.id === "A10b";
    const deferredRow = deferredSetupRows.get(act.id);
    const awaitingReadback = state === "executed" && !(act.id === "A07" && repairWatchers);
    const words = verbose ? goStepWords(plan, act.id, act.title) : goStepLabel(plan, act);
    const heading = verbose ? `${act.id}  ${words}` : words;
    if (state === "skipped") {
      return stop({
        code: raiseSetupRefusal("GO_PLAN_STEP_SKIPPED", "APPROVED"),
        cause: `${words} belongs to the approved plan and is marked skipped. Review the step before continuing.`,
        next: shortCommand("setup", "plan"),
      });
    }
    // A new session starts from live stack state, which can see the applied step even if setup previously
    // paused for its mail confirmation. Recheck the side condition here as well as after a fresh apply.
    if (state === "done") {
      const after = await port.after?.(act);
      if (typeof after === "object") return stop(after);
      if (after === false) return stoppedAfter(act);
      if (typeof after === "number") return { state: "stopped", code: after };
      completed.add(act.id);
      if (act.id === ACT.hub) startEarlyFinding();
      if (port.boundSession !== "installer") port.say([`${heading}: already done.`]);
      continue;
    }
    if (expired()) return stoppedSession();
    if (!awaitingReadback && port.before) {
      const owed = budget(act);
      const neededMs = typeof owed === "number" ? owed : owed.workMs + owed.closeMs;
      // A renewed session waits at the same checkpoint again; a session that cannot be renewed ends the run.
      for (let renewals = 0; ; renewals += 1) {
        const held = await port.before(act);
        if (typeof held === "object") return stop(held);
        if (held === true) break;
        if (port.approvalRefusal?.() || !port.renew || renewals >= 3) return stoppedSession(neededMs);
        await port.heldSession?.finish();
        const renewed = await port.renew(neededMs);
        if (typeof renewed === "number") return { state: "stopped", code: renewed };
        if (renewed !== "renewed") return stoppedSession(neededMs);
      }
      if (expired()) return stoppedSession();
    }
    const owed = budget(act);
    // remainingMs() is the effective end of the session measured from now, so the margin is taken at now = 0.
    const margin = () => {
      const left = port.remainingMs();
      return left === null
        ? null
        : remainingMarginForStep(typeof owed === "number" ? { workMs: owed, closeMs: 0 } : owed, left, 0);
    };
    let fit = awaitingReadback ? null : margin();
    if (fit !== null && !fit.fits && port.renew) {
      await port.heldSession?.finish();
      const renewed = await port.renew(fit.neededMs);
      if (typeof renewed === "number") return { state: "stopped", code: renewed };
      if (renewed === "renewed") fit = margin();
    }
    if (fit !== null && !fit.fits) {
      if (port.sessionEnded) return stoppedSession(fit.neededMs);
      return stop({
        code: raiseSetupRefusal("GO_SESSION_ENDED", "APPROVED"),
        cause: `Your sign-in ends in ${Math.max(0, Math.floor((fit.leftMs ?? 0) / 60_000))} min; this step needs about ${Math.ceil(fit.neededMs / 60_000)} min.`,
        next: port.approvedLine ?? shortCommand("setup", "go", ["--plan-sha", wholePlanSha256(plan)]),
      });
    }
    // Between steps with nothing held is the one safe moment. The step fits already, so a refusal changes nothing.
    if (fit !== null && !port.heldSession?.active) {
      const early = port.renewEarly?.(fit.neededMs) ?? null;
      if (early !== null) return { state: "stopped", code: early };
    }
    port.progress?.begin(`${at + 1}/${plan.acts.length} ${goStepLabel(plan, act)}`);
    if (!(awaitingReadback && port.boundSession === "installer"))
      port.say(["", `${heading}  (step ${at + 1} of ${plan.acts.length})`]);
    if (act.does === "delegation") {
      if (act.committed.whereDnsLives === "elsewhere") await port.heldSession?.finish();
      const delegated = await port.delegate(act);
      if (expired()) return stoppedSession();
      if (!delegated) {
        const handoff = port.dnsHandoff?.();
        const domain = handoff?.domain ?? act.committed.zone ?? "";
        return stop({
          code: raiseSetupRefusal("GO_DNS_DELEGATION_PENDING", "APPROVED"),
          cause: "Warden could not confirm the parent DNS delegation.",
          detail: [
            ...renderDnsHandoff({
              domain,
              zoneId: handoff?.zoneId,
              nameServers: handoff?.nameServers ?? null,
              ttlSeconds: handoff?.ttlSeconds ?? DELEGATION_TTL_SECONDS,
              context: "pending",
            }),
          ],
          next: port.approvedLine ?? shortCommand("setup", "go", ["--plan-sha", wholePlanSha256(plan)]),
        });
      }
      port.progress?.done();
      completed.add(act.id);
      continue;
    }
    if (!awaitingReadback) {
      if (act.id === ACT.stock || act.id === ACT.deploy || act.id === "A11r")
        await port.heldSession?.park(typeof owed === "number" ? owed : owed.workMs);
      // Only the immutable template read overlaps. Each submission still needs its own live authorization.
      const address =
        act.id === ACT.ecsNetwork && states.get(ACT.address) !== "done"
          ? plan.acts.find((step) => step.id === ACT.address)
          : undefined;
      const warm = prefetchTarget(plan, at, states);
      const [step] = await Promise.all([
        act.does === "close"
          ? withCloseRefusalNotice(
              (line) => {
                if (port.progress?.say) port.progress.say(`${line}\n`);
                else port.say([line]);
              },
              () => port.apply(act),
            )
          : port.apply(act),
        address &&
          port.prepareAddress &&
          boundedHook(
            () => port.prepareAddress?.(address) as Promise<void>,
            undefined,
            PREFETCH_WAIT_MS,
            (ms) => port.sleep(ms),
          ),
        warm &&
          warm !== address &&
          port.prefetch &&
          boundedHook(
            () => port.prefetch?.(warm) as Promise<void>,
            undefined,
            PREFETCH_WAIT_MS,
            (ms) => port.sleep(ms),
          ),
      ]);
      if (expired()) return stoppedSession();
      if (step.drift !== undefined) {
        return stop({
          code: raiseSetupRefusal("GO_PLAN_DRIFT", "APPROVED"),
          cause: `${heading} stopped: what it would do now is not what you approved. Nothing was applied from here on.`,
          detail: [...step.drift, "Approve the new plan only if it covers this change."],
          next: await port.freshLine(),
        });
      }
      if (step.code !== OK) {
        return stop(
          step.stop ?? {
            code: raiseSetupRefusal("COMMAND_FAILED", "APPROVED"),
            cause: `${heading} did not finish.`,
            ...(port.approvedLine === undefined ? {} : { next: port.approvedLine }),
          },
          step.code,
        );
      }
      if (act.id === ACT.frontDoor) {
        const mail = [FIRST_SIGN_IN_MAIL, FIRST_SIGN_IN_WAIT];
        if (port.announce) port.announce(mail);
        else port.say(mail);
      }
    }
    if (act.id === "A07") repairWatchers = false;
    const checkpoint = await port.after?.(act);
    if (typeof checkpoint === "object") return stop(checkpoint);
    if (checkpoint === false) return stoppedAfter(act);
    if (typeof checkpoint === "number") return { state: "stopped", code: checkpoint };
    states = await port.states(act.id);
    if (expired()) return stoppedSession();
    let after = states.get(act.id);
    for (
      let waited = 0;
      settles && (after === "pending" || after === "executed") && waited < CLOSE_READBACK_MS;
      waited += SETTLE_POLL_MS
    ) {
      await port.heldSession?.park(SETTLE_POLL_MS);
      if (waited % 60_000 === 0)
        port.say([
          `  ${heading} is applied; waiting for ${act.id === "A10b" ? "load balancer protection" : "the console to answer"} (${Math.round(waited / 60_000)} min)`,
        ]);
      await port.sleep(SETTLE_POLL_MS);
      if (expired()) return stoppedSession();
      states = await port.states(act.id);
      if (expired()) return stoppedSession();
      after = states.get(act.id);
    }
    if (after !== "done" && !(after === "executed" && deferredRow)) {
      const healthLines = (await port.stopHealth?.().catch(() => [])) ?? [];
      port.fail([
        port.reason?.(act.id) ??
          `${act.id} ran and your environment does not report it as done. Nothing is retried; \`warden setup plan\` prints what every row read.`,
        ...healthLines,
      ]);
      return { state: "stopped", code: FAILED };
    }
    // The hub's roles exist once its stack is applied, which reads executed while its row waits for the
    // console endpoint; the early read starts then too, not only when the row later reads done.
    if (act.id === ACT.hub && (after === "done" || after === "executed")) startEarlyFinding();
    const applied = after === "executed" && deferredRow !== undefined && !awaitingReadback;
    port.progress?.done(after === "done" || applied, applied ? "applied" : "done");
    if (after === "done") {
      completed.add(act.id);
    } else if (deferredRow) {
      const available = rowAvailableOn(hosting, deferredRow);
      notice(act.id, deferredRow, available ? "waiting" : "unavailable");
      if (!available) completed.add(act.id);
    }
    if (act.id === "A02") return { state: "resume", after: act.id };
  }
  states = await port.states();
  if (expired()) return stoppedSession();
  const unverified = await unverifiedDeferredRows();
  if (unverified !== null) return { state: "stopped", code: unverified };
  // The early read ran beside the later acts; only the finished run waits for its count, so no act was delayed.
  if (earlyFinding !== undefined) await earlyFinding;
  // The approval may have ended while that bounded wait ran: a finished claim must still be inside it.
  if (expired()) return stoppedSession();
  return { state: "finished", done: completed.size };
}

export { awaitDelegation, type DelegationWait, parentTtlNote } from "./dns-handoff.js";
export { GO_TERMINAL_WORDS } from "./go-output.js";

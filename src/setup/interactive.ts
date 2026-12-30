import { wrapLines } from "../cli/terminal.js";
import { inProgress } from "../install/deploy-window.js";
import { releaseCommand, shortCommand } from "../release/command.js";
import { type Act, type ActId, whatVerifierReads } from "./act.js";
import { ONE_KEYSTROKE, readApproval } from "./approve.js";
import { aboutMinutes } from "./card.js";
import type { PreparedRequest } from "./execute.js";
import { isPerformedAct, performedNoTerminal } from "./performed.js";
import { indented, walkStep } from "./walk.js";

// The walk, as one command. Nothing here reads stdin, and nothing here touches AWS. `plan`, `show --step`, `do --step
// --plan-sha --yes`, `skip` and `console` are still exactly what they were: they are the non-interactive forms, for no
// terminal, a second operator, a script, or an audit replay.

// The terminal, injected. Production builds this from node:readline/promises in src/setup/main.ts; a test passes a
// scripted array.
export interface SetupPrompt {
  ask(question: string, hideReply?: boolean, signal?: AbortSignal): Promise<string>;
  close(): void;
}

export async function confirmFirstPasskey(
  prompt: Pick<SetupPrompt, "ask">,
  terms: string,
  signal: AbortSignal,
): Promise<boolean> {
  let answer = await prompt.ask(`${terms}\nApprove these terms and enrol this passkey? Type y or n: `, false, signal);
  if (!/^(?:y|yes|n|no)?$/i.test(answer.trim())) {
    answer = await prompt.ask("Type y to approve or n to cancel: ", false, signal);
  }
  return /^(?:y|yes)$/i.test(answer.trim());
}

// Where the walk is, for the one thing a signal handler has to be able to say truthfully. It is mutated by the loop and
// read by the handler, because the two run at moments that cannot be ordered.
export interface WalkProgress {
  cancelHeld?: () => boolean;
  // The act at the cursor, once its card has been printed.
  act: ActId | null;
  // The stack operation AWS has been asked to execute. Once this is set, Ctrl-C stops the watching and nothing else.
  stackId: string | null;
  // The execute this step has prepared and AWS has not answered.
  request?: PreparedRequest | undefined;
  interrupted?: true;
  readOperation?: (stack: string) => Promise<string | undefined>;
  resume?: string;
}

export function newProgress(): WalkProgress {
  return { act: null, stackId: null };
}

export function trackStackOperation(
  progress: WalkProgress | undefined,
  readOperation: NonNullable<WalkProgress["readOperation"]>,
) {
  return progress === undefined
    ? {}
    : {
        onPrepared: (request: PreparedRequest) => {
          progress.request = request;
          if (progress.interrupted) request.stop();
        },
        onExecuted: (stackId: string) => {
          progress.request = undefined;
          progress.stackId = stackId;
          progress.readOperation = readOperation;
        },
      };
}

function stopsUnsent(request: PreparedRequest): boolean {
  try {
    return request.stop();
  } catch {
    return false;
  }
}

// "watch lost (Ctrl-C)" row, said at the moment it happens rather than found in a table afterwards.
export async function interruptLines(progress: WalkProgress): Promise<string[]> {
  const { stackId, readOperation, resume, request } = progress;
  progress.interrupted = true;
  let detail = "This run had not asked CloudFormation to execute a change.";
  if (request && !stopsUnsent(request)) {
    detail = "Setup was asking CloudFormation to execute a change. Warden does not know yet whether AWS started it.";
  } else if (stackId !== null) {
    const status = await readOperation?.(stackId).catch(() => undefined);
    if (status === undefined || !/^[A-Z][A-Z_]*_(?:IN_PROGRESS|COMPLETE|FAILED)$/.test(status)) {
      detail = "Warden could not read whether the stack operation is still in progress.";
    } else if (inProgress(status)) {
      detail = `CloudFormation reports an operation is still in progress (${status}).`;
    } else {
      detail = `CloudFormation reports the stack is idle (${status}).`;
    }
  }
  return ["", "Stopped watching setup.", detail, "Next:", `  ${resume ?? shortCommand("setup")}`];
}

// ---- what an answer at the act prompt means ----

export type WalkChoice =
  | { kind: "approve"; planSha256: string | null }
  | { kind: "skip" }
  | { kind: "show" }
  | { kind: "quit" }
  // Not an answer the walk can act on. `lines` is what to print before asking again; nothing has been done.
  | { kind: "again"; lines: readonly string[] };

const QUIT = new Set(["q", "quit", "stop", "exit"]);

// The act id is the approval and there is no other.
export function readWalkChoice(typed: string, act: Act, cardPlanSha256: string | null = null): WalkChoice {
  const answer = typed.trim().toLowerCase();
  if (QUIT.has(answer)) return { kind: "quit" };
  if (answer === "d" || answer === "show" || answer === "card") return { kind: "show" };
  if (answer === "skip") return { kind: "skip" };
  const approval = readApproval(typed, act, cardPlanSha256);
  if (approval.approved) return { kind: "approve", planSha256: approval.planSha256 };
  return { kind: "again", lines: approval.lines };
}

// A local act has no call behind it, so there is nothing to approve and the act id is not an answer here.
export type LocalChoice =
  | { kind: "done" }
  | { kind: "skip" }
  | { kind: "show" }
  | { kind: "quit" }
  | { kind: "again"; lines: readonly string[] };

export function readLocalChoice(typed: string, act: Act): LocalChoice {
  const answer = typed.trim().toLowerCase();
  if (QUIT.has(answer)) return { kind: "quit" };
  if (answer === "d" || answer === "show" || answer === "card") return { kind: "show" };
  if (answer === "skip") return { kind: "skip" };
  if (answer === "done") return { kind: "done" };
  if (answer === act.id.toLowerCase() && isPerformedAct(act)) {
    return {
      kind: "again",
      lines: [
        "",
        `${act.id} stopped above, and nothing it had not reached was done. Type \`done\` and Warden reads`,
        `${whatVerifierReads(act)} again and offers ${act.id} once more if ${act.verifiedBy} does not read it as done.`,
      ],
    };
  }
  if (answer === act.id.toLowerCase()) {
    return {
      kind: "again",
      lines: [
        "",
        `${act.id} is not a step Warden does, so typing its id approves nothing: there is no call behind it and`,
        `nothing for an approval to bind to. Type \`done\` once you have done it and ${act.verifiedBy} will read`,
        `${whatVerifierReads(act)}.`,
      ],
    };
  }
  return {
    kind: "again",
    lines: [
      "",
      `That is not one of the answers here. Type \`done\` when you have done ${act.id}${act.optional ? ", `skip` to leave it out" : ""},`,
      "`show` to print the step summary again, or `q` to stop. Nothing has been done.",
    ],
  };
}

interface PromptView {
  readonly optional?: boolean;
  readonly local: boolean;
  readonly verbose?: boolean | undefined;
  readonly columns?: number;
}

export function actPromptLines(act: Act, opts: PromptView): string[] {
  const [title, purpose] = walkStep(act);
  return wrapLines(
    [
      opts.verbose ? `${act.id} · ${title}` : title,
      purpose,
      opts.local ? "Type done when ready." : `Type ${opts.verbose ? act.id : "approve"} to continue.`,
      `Type d for details${opts.optional ? ", skip to leave this step out" : ""}, or q to stop.`,
      ...(opts.local ? [] : ["Ctrl-C here stops before the step is executed."]),
    ],
    opts.columns ?? 80,
  );
}

export function actPromptQuestion(act: Act, opts: PromptView): string {
  const action = opts.local ? "done" : opts.verbose ? act.id : "approve";
  return `${action} / d${opts.optional ? " / skip" : ""} / q > `;
}

export function walkApproval(answer: string, act: Act): string {
  return answer.trim().toLowerCase() === "approve" ? act.id : answer;
}

/** The underlying operation still binds its approval to the step it prepared. */
export function performedWalkPrompt(
  prompt: SetupPrompt,
  act: Act,
  verbose: boolean | undefined,
  output: (lines: readonly string[]) => void,
  details: () => void,
) {
  const captured: string[] = [];
  let decided = false;
  let stopped = false;
  return {
    diagnostics: captured,
    stopped: () => stopped,
    async run(step: () => Promise<boolean>) {
      const completed = await step();
      if (!completed && !decided && captured.length > 0) output(captured);
      return completed;
    },
    say(lines: readonly string[]) {
      if (verbose || decided) output(lines);
      else captured.push(...lines);
    },
    prompt: verbose
      ? prompt
      : {
          close: () => prompt.close(),
          async ask(question: string, hide?: boolean, signal?: AbortSignal) {
            const prefix = `Type ${act.id} to `;
            if (!question.startsWith(prefix)) return prompt.ask(question, hide, signal);
            const action = question.slice(prefix.length).replace(/, anything else to .*$/, "");
            for (;;) {
              const answer = await prompt.ask(`Type approve to ${action}, d for details, or q to stop: `, hide, signal);
              if (["d", "show", "card"].includes(answer.trim().toLowerCase())) details();
              else {
                decided = true;
                stopped = QUIT.has(answer.trim().toLowerCase());
                return walkApproval(answer, act);
              }
            }
          },
        },
  };
}

// A local act cannot be approved, because Warden submits nothing for it — so `A06` typed at its prompt is a person
// approving an act that has no call behind it, and saying that is better than doing nothing quietly.
// A performed act's card in the walk passes what it read: the plan hash it printed, or that the act cannot run from here,
// when no line that approves it is offered at all.
export function localActNote(
  act: Act,
  note?: ActNote,
  card: { planSha256?: string | null; cannotRun?: boolean } = {},
): string[] {
  if (isPerformedAct(act)) {
    return [
      ...(note?.cardNotes ?? []).map((n) => `  note  ${n}`),
      `Warden does ${act.id} itself, with your session: each change in AWS is printed before it is made, and made`,
      "only on the step id typed here.",
      ...(card.cannotRun === true
        ? []
        : [`With no terminal:  ${performedNoTerminal(act.id, card.planSha256 ?? null)}.`]),
      `Afterwards ${act.verifiedBy} reads ${whatVerifierReads(act)}; it never takes your word for it.`,
    ];
  }
  return [
    ...(note?.cardNotes ?? []).map((n) => `  note  ${n}`),
    `${act.id} is yours to do at your own keyboard. Warden submits nothing for it and has nothing to approve:`,
    `its state is whatever ${act.verifiedBy} reads of ${whatVerifierReads(act)}, now and on every later run. Type`,
    `\`done\` when you have done it and Warden will read ${whatVerifierReads(act)} again — it never takes your word for it.`,
  ];
}

// ---- hand-offs ----

// A hand-off is somebody else's act. The walk prints what to ask for and who must do it, and moves on: the cursor never
// sits on one, because an operator who cannot do a thing at this keyboard must not be blocked by it.
export interface ActNote {
  purpose: string;
  who?: string;
  cardNotes?: readonly string[];
  because: readonly string[];
}

// The sentence alone, for the journal.
export function handoffReason(why: string): string {
  return why.split("\n")[0] ?? why;
}

export function handoffLines(act: Act, note: ActNote | undefined, why: string): string[] {
  return [
    "",
    `HAND-OFF  ${act.id} — ${act.title}${act.optional ? "  (optional)" : ""}    ${aboutMinutes(act.disclosure.typicalMs)}`,
    ...(note === undefined ? [] : [`  what to ask for   ${note.purpose}`]),
    ...(note?.who === undefined ? [] : [`  who must do it    ${note.who}`]),
    ...(note?.cardNotes ?? []).map((n) => `  note              ${n}`),
    `  how Warden knows  ${act.verifiedBy} reads your environment. Nobody has to tell Warden this happened.`,
    ...indented(why, "                    "),
    `  the whole step summary    ${releaseCommand("setup", "show", ["--step", act.id])}`,
    "",
    "Setup moves on. This step is completed separately.",
  ];
}

// ---- the change set, which is AWS's answer and not Warden's prediction ----

export const CHANGE_SET_QUESTION = "Execute this CloudFormation change set? (Enter to run it, or `no` to stop) > ";

// A plain confirmation, and it is plain on purpose.
export function readChangeSetConfirmation(typed: string): "run" | "stop" | "again" {
  const answer = typed.trim().toLowerCase();
  if (answer === "") return "run";
  if (["y", "yes", "run", "go", "ok", "execute"].includes(answer)) return "run";
  if (["n", "no", "q", "quit", "stop", "cancel"].includes(answer)) return "stop";
  return "again";
}

export const CHANGE_SET_AGAIN = "That is neither. Enter runs it; `no` stops. Nothing has been executed.";

export function notExecutedLines(act: Act, changeSetId: string): string[] {
  return [
    `${act.id} was not executed. You read CloudFormation's own change list and stopped, which is the point of being`,
    "shown it.",
    `The change set ${changeSetId} executed nothing and was deleted. Nothing in your account has been created or`,
    "modified by this step.",
  ];
}

// ---- no terminal ----

// Without a terminal, setup prints the plan and the command for the next step.
export function noTerminalLines(cursor: ActId | null, planSha: string | null, release?: string): string[] {
  if (cursor === null) {
    return [
      "",
      "There is no next setup step to run here.",
      `\`${releaseCommand("setup", "plan", [], release)}\` prints this list again whenever you want it.`,
    ];
  }
  return [
    "",
    `This is not a terminal, so there is nobody to type a step id. At a terminal, \`${releaseCommand("setup", undefined, [], release)}\` walks this list`,
    "with you, one step at a time. From here, the same step is done by name and by hash:",
    `  ${releaseCommand("setup", "show", ["--step", cursor], release)}`,
    `  ${releaseCommand("setup", "do", ["--step", cursor, "--plan-sha", planSha ?? "<hash>", "--yes"], release)}`,
    "",
    ONE_KEYSTROKE,
  ];
}

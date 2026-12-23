import { ExitCode } from "../model/exit.js";
import type { Sha256Hex } from "../model/primitives.js";
import { releaseCommand } from "../release/command.js";
import type { Act } from "./act.js";
import { isPerformedAct, performedNoTerminal } from "./performed.js";

// Approval. **The approval is the typed act id.** `y`, Enter and `yes` are refused, for one reason and it is worth
// saying out loud: an approval that is one keystroke is one you can give by accident. And the naming rule, which this
// file exists partly to hold: this prompt is NEVER called signing.

export const ONE_KEYSTROKE = "Type the step id: one keystroke is too easy to give by accident.";

// An approval carries the plan hash the operator was actually shown, never the one the engine is about to run:
// executeAct compares the two and refuses if they differ, so a re-plan between the card and the typed id cannot be
// executed on the old consent.
export type Approval =
  | { approved: true; how: "typed" | "flags"; planSha256: string | null }
  | { approved: false; exitCode: ExitCode | null; lines: readonly string[] };

// null exitCode = ask again; this is an interactive refusal, not the end of the process.
function again(...lines: string[]): Approval {
  return { approved: false, exitCode: null, lines };
}

const ACT_SHAPED = /^[Aa][0-9]{2}$/;
const ONE_WORD_YES = new Set(["y", "yes", "yep", "yeah", "ok", "okay", "sure", "go", "do it", "enter", "\r"]);

// An act with no stack operation has nothing to approve unless Warden performs it: otherwise there is no call behind
// it, so there is nothing for a typed id to bind to, and readLocalChoice refuses one. A card that printed its plan hash
// passes it, so the line it offers is the one that approves that plan; a card that printed none points at the command
// that prints it, never at a hash it does not show.
/** Joins the typed approval to the line that approves the same plan with no terminal. */
export const NO_TERMINAL = "  — or, with no terminal:  ";

export function approvalPrompt(act: Act, planSha256: string | null = null): string {
  if (isPerformedAct(act)) {
    return `To do this, type the step id:  ${act.id}${NO_TERMINAL}${performedNoTerminal(act.id, planSha256)}`;
  }
  return act.stack === undefined
    ? `Nothing here is Warden's to submit, so there is no step id to type. ${act.verifiedBy} reads whether it is done.`
    : `To do this, type the step id:  ${act.id}`;
}

// What the operator typed, against the act they were shown.
export function readApproval(typed: string, act: Act, cardPlanSha256: string | null = null): Approval {
  const answer = typed.trim();
  if (answer === "") {
    return again(ONE_KEYSTROKE, approvalPrompt(act, cardPlanSha256));
  }
  if (ONE_WORD_YES.has(answer.toLowerCase())) {
    return again(ONE_KEYSTROKE, `Nothing has been done. ${approvalPrompt(act, cardPlanSha256)}`);
  }
  if (answer.toUpperCase() === act.id.toUpperCase()) {
    return { approved: true, how: "typed", planSha256: cardPlanSha256 };
  }
  if (ACT_SHAPED.test(answer)) {
    return again(
      `That is ${answer.toUpperCase()}. The step on this screen is ${act.id} — ${act.title}.`,
      "Nothing has been done.",
      approvalPrompt(act, cardPlanSha256),
    );
  }
  return again(`That is not a step id. Nothing has been done.`, approvalPrompt(act, cardPlanSha256));
}

// ---- the non-interactive door ----

export interface ApprovalFlags {
  act?: string | undefined;
  planSha?: string | undefined;
  to?: string | undefined;
  yes?: boolean | undefined;
}

export const WATCH_APPROVAL_CHANGE = "Setup approvals now include the Watch scope and the organization ID.";

const SHA256 = /^[0-9a-f]{64}$/;

// `warden setup do --step A11 --plan-sha <64 hex> --yes`, and nothing else. The plan hash binds the approval to the
// exact parameter map, so a script cannot approve a different act — or the same act with a different parameter — than
// the one a human read.
export function checkApprovalFlags(
  act: Pick<Act, "id" | "title">,
  planSha256: Sha256Hex,
  flags: ApprovalFlags,
): Approval {
  if (flags.yes !== true) {
    return {
      approved: false,
      exitCode: ExitCode.USAGE,
      lines: [
        "Use the approval command below when running without a terminal.",
        `Approve this one step with:  ${releaseCommand("setup", "do", ["--step", act.id, "--plan-sha", planSha256, "--yes"], flags.to)}`,
      ],
    };
  }
  const named = (flags.act ?? "").trim().toUpperCase();
  if (named !== act.id.toUpperCase()) {
    return {
      approved: false,
      exitCode: ExitCode.CONFIG_INVALID,
      lines: [
        `--step ${named === "" ? "(absent)" : named} approves a step this run is not about to do.`,
        `The step here is ${act.id} — ${act.title}. Nothing has been done.`,
      ],
    };
  }
  const given = (flags.planSha ?? "").trim().toLowerCase();
  if (!SHA256.test(given)) {
    return {
      approved: false,
      exitCode: ExitCode.CONFIG_INVALID,
      lines: [
        "--plan-sha is 64 lowercase hex characters: the hash of the plan you read.",
        `This plan is ${planSha256}. Nothing has been done.`,
      ],
    };
  }
  if (given !== planSha256) {
    return {
      approved: false,
      exitCode: ExitCode.CONFIG_INVALID,
      lines: [
        "The plan changed since that hash was taken, so the approval does not cover what is about to run.",
        `approved  ${given}`,
        `about to run  ${planSha256}`,
        WATCH_APPROVAL_CHANGE,
        `Read the step again with \`${releaseCommand("setup", "show", ["--step", act.id], flags.to)}\`. Nothing has been done.`,
      ],
    };
  }
  return { approved: true, how: "flags", planSha256: planSha256 };
}

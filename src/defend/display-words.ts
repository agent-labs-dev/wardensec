import { ACTION_WORDS, KEY_HOLD_WORDS } from "./words.js";

// Plainer words for a few signed phrases. The signed words (planWords) are hashed and never change; a swap only
// redraws them beside the exact words. The console and the signer page share this table so both say the same; it sits
// beside the signed words because the signer may not import the console.
export const DISPLAY_SWAPS: readonly (readonly [string, string])[] = Object.freeze([
  [ACTION_WORDS["aws.iam.access_key.deactivate"].does, `Warden turns off this key. ${KEY_HOLD_WORDS}`],
  ["restores the boundary recorded before the act", "restores the permissions boundary it had before this step"],
  ["Linked by behaviour, not by lineage: confirm.", "Linked by behavior, not by lineage: confirm it is theirs."],
  // The words of the plan that name a coined thing, drawn plainly (plain-words pass); each pair is an exact signed phrase.
  ["Restores the four settings recorded before the act.", "Restores the four settings recorded before the action."],
  [
    "Removes the address from the block set unless another live act holds it.",
    "Removes the address from the block set unless another live action holds it.",
  ],
  ["Another policy may still admit what this act blocks.", "Another policy may still admit what this action blocks."],
  [
    "Workloads using this target will fail their calls while the act lasts.",
    "Workloads using this target will fail their calls while the action lasts.",
  ],
  [
    "Cluster access through this principal is not contained by this act.",
    "Cluster access through this principal is not contained by this action.",
  ],
  [
    "The cluster also admits users through the aws-auth map, which this act cannot change.",
    "The cluster also admits users through the aws-auth map, which this action cannot change.",
  ],
  [
    "A session issued before the act may be valid again after the revert.",
    "A session issued before the action may be valid again after the revert.",
  ],
  [
    "A stack or GitOps controller manages this target and may undo the act.",
    "A stack or GitOps controller manages this target and may undo the action.",
  ],
  [
    "Defend is not enabled for this kind of act or this scope.",
    "Defend is not enabled for this kind of action or this scope.",
  ],
  ["This act was already decided.", "This action was already decided."],
  ["The authority ledger does not read as one chain.", "The ledger does not read as one chain."],
  ["The authority ledger is older than the last one Defend saw.", "The ledger is older than the last one Defend saw."],
  [
    "A signature is not from a current keeper's passkey of the required class.",
    "A signature is not from a current approver's passkey of the required class.",
  ],
  [
    "The act's class differs from the class Warden computed.",
    "The action's class differs from the class Warden computed.",
  ],
  ["This act needs a signature from the terminal.", "This action needs a signature from the terminal."],
  ["The account's guard is not in place.", "The account's organization policy is not in place."],
  [
    "The cited finding does not hold what the act says it does.",
    "The cited finding does not hold what the action says it does.",
  ],
  ["Another live act already holds this target.", "Another live action already holds this target."],
  ["The act it names is not live.", "The action it names is not live."],
  ["The rate limit for acts is reached.", "The rate limit for actions is reached."],
  ["The cap on live acts is reached.", "The cap on live actions is reached."],
  [
    "The act would only partly take effect, which a standing order may not do.",
    "The action would only partly take effect, which a standing order may not do.",
  ],
  ["A keeper canceled the act before it ran.", "An approver canceled the action before it ran."],
  ["Three wrong confirmations; the act was voided.", "Three wrong confirmations; the action was voided."],
  [
    "No open incident suggested this target, and the second keeper or the confirmation did not arrive in time.",
    "No open incident suggested this target, and the second approver or the confirmation did not arrive in time.",
  ],
  [
    "A keeper signed in from this address in the last 30 days.",
    "An approver signed in from this address in the last 30 days.",
  ],
  [
    "Calls through a VPC endpoint carry no source address, so the address part of the fence does not refuse them.",
    "Calls through a VPC endpoint carry no source address, so the address part of the session cutoff does not refuse them.",
  ],
  // What a step was put through before it was signed is a live re-read of its target.
  ["The dry run says it would fail:", "The live check says it would fail:"],
  ["Drill: nothing will be changed.", "Test run: nothing will be changed."],
  // What Defend says it did, as a case's timeline records it: one verb for the act, as the plan's steps say it.
  ["fenced sessions", "cut off sessions"],
  ["sessions fenced", "sessions cut off"],
  [
    "Held until a second keeper signs or you confirm by mail; you can cancel them before they run:",
    "Held until a second approver signs or you confirm by email; once they run, each ends by itself at the end of its time box:",
  ],
] as const);

/** A signed phrase as the reading layer draws it: every swap applied, everything else unchanged. */
export function displayWords(s: string): string {
  return DISPLAY_SWAPS.reduce((out, [from, to]) => out.split(from).join(to), s);
}

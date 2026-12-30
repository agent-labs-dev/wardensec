// The words of the one more check of a signed plan: the plan page, the chat and Defend all say them from here.
import { failureCopy } from "./failure-copy.js";

/** After "the": "the step", "the 3 steps". At the start of a sentence use `nSteps`. */
const someSteps = (n: number): string => (n === 1 ? "step" : `${n} steps`);
const nSteps = (n: number): string => `${n} ${n === 1 ? "step" : "steps"}`;
/** Whole minutes: the steps start at a time that the page says beside it. */
const minutesWords = (n: number): string => `${n} ${n === 1 ? "minute" : "minutes"}`;

/**
 * One more check of a signed plan. Where one person approves, it is four words from a Warden mail, typed on the plan
 * page: every state of that box is said here. `waits` counts the steps that wait for it.
 */
export const PLAN_CHECK_WORDS = Object.freeze({
  /** Under a plan with steps that wait: what "one more check" is on this install. */
  means_one: (minutes: number): string =>
    `One more check means: you type four words from a Warden mail. The steps then run${minutes === 0 ? "" : ` ${minutesWords(minutes)} later`}.`,
  means_two: "One more check means: a second approver signs this plan too.",
  held_tag: "waits for one more check",
  held_detail: "This step runs only after one more check.",
  counts: (now: number, waits: number): string =>
    waits === 0
      ? `${now === 1 ? "The step starts" : `All ${now} steps start`} when you sign.`
      : `${now} ${now === 1 ? "step starts" : "steps start"} when you sign; ${waits} ${waits === 1 ? "waits" : "wait"} for one more check.`,
  case_waits: "You can cancel the steps that wait until they run.",

  signed: (you: boolean): string => (you ? "You signed." : "Signed."),
  key_on: "The leaked key still works.",
  key_off: "The leaked key is off.",
  done: (done: number, total: number): string => `Done: ${done} of ${total}.`,
  running: (n: number): string => `${nSteps(n)} ${n === 1 ? "runs" : "run"} now.`,
  not_worked: (n: number): string => `${nSteps(n)} did not work.`,
  needs: (waits: number, total: number, you: boolean): string => {
    const which = waits === total ? (waits === 1 ? "The step" : `All ${waits} steps`) : `The other ${someSteps(waits)}`;
    return `${which} ${waits === 1 ? "needs" : "need"} one more check from ${you ? "you" : "the approver"}.`;
  },
  lede: "Type the four words we just mailed you. So nobody can do this with your passkey alone.",
  lede_coming:
    "Warden mails you four words within a minute. Type them here. So nobody can do this with your passkey alone.",
  no_mail_pending:
    "The mail with the four words did not reach you: your confirmation address is not confirmed yet. Confirm it, then plan this case again.",
  no_mail_missing:
    "No mail with four words went out: you have no confirmation address. Add one, then plan this case again.",
  no_mail_open: "Open Alerts",
  /** The address was read at the last check: she may have confirmed it since, and hold the mail. */
  lede_anyway: "If a mail did reach you, type its four words here.",
  label: "Four words from the mail",
  until: (at: string): string => `The words work until ${at}.`,
  confirm: "Confirm with your passkey",
  handoff: "Your passkey page shows the same words. Sign only if they match.",
  handoff_typed: "The words you typed:",
  handoff_seal: "Check words of the plan:",
  handoff_open: "Open the passkey page",
  after: (waits: number, at: string, minutes: number): string =>
    `Then the ${someSteps(waits)} ${waits === 1 ? "runs" : "run"} at about ${at}, ${minutesWords(minutes)} from now.`,
  empty: "Type the four words from the mail. Nothing was confirmed.",
  wrong: "Those are not the four words from the newest mail. Nothing was confirmed.",
  typed: (n: number): string => `You typed ${n} ${n === 1 ? "word" : "words"}.`,
  spelling: (word: string): string => `Check the spelling of "${word}".`,
  tries: (n: number): string => (n === 1 ? "You can try one more time." : `You can try ${n} more times.`),
  late: (at: string): string =>
    `Warden has not answered the words you typed at ${at}. Reload this page in a minute, or type them again.`,

  checking_title: (you: boolean): string => (you ? "You typed the four words." : "The four words were typed."),
  checking: (at: string): string => `Warden got them at ${at} and checks them within a minute.`,
  checking_then: (waits: number, at: string): string =>
    `If they are right, the ${someSteps(waits)} ${waits === 1 ? "runs" : "run"} at about ${at}.`,
  look_again: "See the answer",

  confirmed: (you: boolean): string => (you ? "You confirmed." : "Confirmed."),
  confirmed_before: "You already confirmed this plan.",
  runs_at: (waits: number, at: string): string =>
    `The ${someSteps(waits)} ${waits === 1 ? "runs" : "run"} at about ${at}.`,
  runs_now: (waits: number): string => `The ${someSteps(waits)} ${waits === 1 ? "runs" : "run"} now.`,

  cancel: (waits: number): string => (waits === 1 ? "Cancel the step that waits" : "Cancel the steps that wait"),
  cancelled: "Cancelled.",
  refused: "Three wrong tries.",
  ended: (at: string): string => `This plan ended at ${at}.`,
  nothing_more: "Nothing more runs.",
  never: (waits: number): string => `The ${someSteps(waits)} that waited will not run.`,
  replaced: "A newer plan replaced this one, so the steps that wait here will not run.",
  newest: "Open the newest plan",
  /** Asks for a plan of the whole case, so that what did not run is in it. */
  again: "Plan this case again",
  again_note:
    "Warden checks the whole case again. The new plan can repeat steps already in place, and can leave out steps that waited.",
  /** Asks only for what the case gained since: a remainder never holds a step of the plan it follows. */
  remainder: "Check for remaining steps",
  remainder_note:
    "This case has changed since this plan. Warden can check whether any steps remain. There may be none.",
  /** The answer to that ask, while it is made and when it holds no step. */
  remainder_checking: "Checking for remaining steps",
  remainder_checking_note: "Warden is checking the newest version of the case. Reload this page in a few seconds.",
  remainder_none: "No steps to add",
  remainder_none_note: "Warden checked the case and found no steps to add to the earlier plan. Nothing was changed.",
  remainder_back: "Open the earlier plan",
  unread: failureCopy`Where the one more check of this plan stands could not be read. The state read is incomplete. Reload this page.`,

  /** The head of the plan below the box: the box says what waits. */
  state_signed: "Signed",
  /** On Defend, first: a signed plan that waits. */
  card_words: (plan: string, waits: number, you: boolean): string =>
    `Plan ${plan}: ${nSteps(waits)} ${waits === 1 ? "needs" : "need"} one more check from ${you ? "you" : "the approver"}`,
  card_until: (at: string): string => `Type the four words from the mail by ${at}.`,
  card_checking: (plan: string): string => `Plan ${plan}: Warden checks the four words`,
  card_confirmed: (plan: string, waits: number, at: string): string =>
    `Plan ${plan}: ${nSteps(waits)} ${waits === 1 ? "runs" : "run"} at about ${at}`,
  /** On the page after a signature, and on Defend: the button to the box. */
  type_words: "Type the four words",
  open_plan: "Open the plan",
  mail_next: (waits: number): string =>
    `Your signature is recorded. The ${someSteps(waits)} that ${waits === 1 ? "waits needs" : "wait need"} one more check from you: four words that Warden mails you now.`,
  receipt: "Confirmation recorded",
  receipt_again: "Already recorded",
  receipt_next: "Warden checks the four words within a minute. The plan's page then says when the steps run.",
  nothing_confirmed: "Nothing was confirmed.",
  not_yours: "Only the approver who signed this plan can type the four words. Nothing was confirmed.",
  not_waiting: "This plan does not wait for four words. Nothing was confirmed.",
  cancel_note: "Cancelled on the plan page",
  cancel_recorded:
    "Your cancel is recorded. Warden reads it within a minute. After that the steps that wait cannot run.",
});

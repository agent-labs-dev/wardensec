import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";

// Turning Defend off: what the page offers and why a draft or a signature is refused.

const things = (n: number): string => (n === 1 ? "1 item" : `${n} items`);

export const DEFEND_OFF_WORDS = Object.freeze({
  ready: "Defend is paused and holds nothing. Turning it off removes the roles it acts with.",
  walk: "Undo all, then turn off",
  walk_lede: "Defend needs its response role to undo what it holds, so turning it off comes last.",
  step_pause: "Pause Defend",
  step_paused: "Defend is paused.",
  step_undo: "Undo all",
  step_undoing: "Every undo is signed. Each one shows under Holding now until it finishes.",
  step_clear: "Defend holds nothing.",
  get step_unread() {
    return readFailures.holds();
  },
  step_off: "Turn off is available once Defend is paused and holds nothing.",
  held: (n: number) =>
    `Defend still holds ${things(n)}. Undo ${n === 1 ? "it" : "them"} before turning Defend off, because Warden needs its response role to release ${n === 1 ? "it" : "them"}. Choose Undo all in Settings › Defend.`,
  get unread() {
    return failureCopy`${readFailures.holds()} Defend stays on.`;
  },
  not_paused: "Pause Defend before turning it off, so it starts nothing new. Choose Pause now in Settings › Defend.",
  settling:
    "Defend was paused a moment ago, and an action it had already started may still finish. Try again in two minutes.",
  lapsing:
    "This pause could end before Defend is off, and Defend could then act with nothing left to undo it. Choose Pause again in Settings › Defend, or ask another approver to, then turn Defend off.",
  pause_again: "Pause again, then turn off",
  pause_again_lede:
    "This pause could end before Defend is off, so pause it again first. With more than one approver, each pause lasts 60 minutes.",
  resuming: "A signed resume is waiting to take effect. Withdraw it before turning Defend off.",
  turning_off: "Turning Defend off is signed and waiting to take effect. Withdraw that before ending the pause.",
});

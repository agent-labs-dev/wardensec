// The words of a plan's one sign path: the case action, the plan page button, the hand-off page, the two parts.

/**
 * The time left to sign, in words, so it never reads as a second clock time beside "Sign by 14:59 UTC":
 * "14 min 23 s left", "45 s left", "1 h 5 min left", and "no time left" once it has passed.
 */
export function timeLeftWords(seconds: number): string {
  const s = Math.floor(seconds);
  if (!Number.isFinite(s) || s <= 0) return "no time left";
  if (s < 60) return `${s} s left`;
  if (s < 3600) return `${Math.floor(s / 60)} min${s % 60 === 0 ? "" : ` ${s % 60} s`} left`;
  const m = Math.floor((s % 3600) / 60);
  return `${Math.floor(s / 3600)} h${m === 0 ? "" : ` ${m} min`} left`;
}

/** timeLeftWords for the live scripts, which redraw the countdown each second: the same words, as plain ES5. */
export const TIME_LEFT_JS = `function timeLeftWords(seconds) {
    var s = Math.floor(seconds);
    if (!isFinite(s) || s <= 0) return 'no time left';
    if (s < 60) return s + ' s left';
    if (s < 3600) return Math.floor(s / 60) + ' min' + (s % 60 === 0 ? '' : ' ' + (s % 60) + ' s') + ' left';
    var m = Math.floor((s % 3600) / 60);
    return Math.floor(s / 3600) + ' h' + (m === 0 ? '' : ' ' + m + ' min') + ' left';
  }`;

/** The heads of the card that says what breaks if the plan is signed. The passkey page draws the same ones. */
export const DECISION_WORDS = Object.freeze({
  when: "When you sign",
  stops: "What stops working",
  more: (n: number): string => `${n} more in the steps below.`,
  admin: "Administrator access",
  ends: "How it ends",
  undoes_after: (box: string): string => `Undoes itself after ${box}.`,
  undoes_at: (at: string): string => `Undoes itself at ${at}.`,
  stays: "Does not undo itself.",
});

export const SIGN_PATH_WORDS = Object.freeze({
  /** The plan page: the steps, read before signing. */
  review: "Review the plan",
  review_and_sign: "Review and sign",
  sign: "Sign with your passkey",
  /** After the countdown on the case's sign line: "14 min 23 s left" then this. */
  to_sign: "to sign.",
  part: Object.freeze({ contain: "Now: stop the attack", secure: "Next: close the way in" }),
  /** The same parts on a case that is not an active attack, which may not say "attack". */
  part_quiet: Object.freeze({ contain: "Now: contain it", secure: "Next: close the way in" }),
  seal_lede:
    "Sign only if your passkey page shows this plan id and these six words; it asks you to type the first two.",
  /** One step's limit, and behind Why? its reason: "Lasts 1 h." and "So a mistaken isolation cannot break production for long." */
  lasts_short: (box: string): string => `Lasts ${box}.`,
  lasts_why: (why: string): string => `${why.charAt(0).toUpperCase()}${why.slice(1)}.`,
  /** Under the steps: what happens when a step's time runs out. */
  steps_end: "Each step ends by itself when its time is up, unless an approver renews it with a fresh signature.",
  contains: "Contains",
  technical: "Technical details",
  handoff_title: "Check these words, then sign",
  handoff_lede:
    "Your passkey page shows the plan and asks you to type the first two of the plan's six check words below. Sign there only if the plan id and the other four match.",
});

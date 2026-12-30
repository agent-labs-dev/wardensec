import { listWords } from "./settings.js";

// The words of the page every address shows until the owner has signed once. One step, said once.

export const GRADES = ["critical", "high", "medium", "low"] as const;
type Grade = (typeof GRADES)[number];
export type Numbers = Readonly<Record<Grade, number>>;

/** What one check found. It has no place for a name. `says` is null when Warden has no words of its own for the check. */
export interface FoundCheck {
  readonly grade: Grade;
  readonly says: string | null;
  readonly times: number;
}

const count = (n: number): string => n.toLocaleString("en-US");
/** "12 high, 30 medium and 1 low"; empty when there is none. */
const grades = (n: Numbers): string =>
  listWords(
    GRADES.filter((grade) => n[grade] > 0).map((grade) => `${count(n[grade])} ${grade}`),
    "",
  );
const problems = (n: number): string => (n === 1 ? "1 critical problem" : `${n} critical problems`);

/** The start of the file name setup gives the words file (src/setup/entry.ts). */
export const SETUP_WORDS_FILE = "setup-words-";

export const BEFORE_SIGNATURE_WORDS = Object.freeze({
  title: "One step is left: make yourself the approver",
  start: "Start (about 2 minutes)",
  // Why the step matters, in open text on every state that has the button.
  judges: "Warden does not judge what happens in your account until you do this step.",
  no_case: "Until then it opens no case, even for an attack.",
  // Plain text: every case address shows this same page until the signature.
  cases_wait: (n: number) =>
    n === 1
      ? "Warden holds 1 open case. You see it after this step."
      : `Warden holds ${n} open cases. You see them after this step.`,

  scan: (first: boolean, at: string) => `The ${first ? "first" : "last"} scan ended at ${at}`,
  found: (n: number, atLeast: boolean) =>
    n === 0 ? "found no critical problems" : `found ${atLeast ? "at least " : ""}${problems(n)}`,
  gaps: "It could not check everything.",
  alerts: (n: number, more: boolean) =>
    `GuardDuty reports ${more ? `${n} more` : problems(n)}. Warden has not confirmed ${n === 1 ? "it" : "them"}.`,
  scanning: "Warden is checking your settings now. You can do this step while it runs.",
  not_scanned: "The first scan has not started yet. You can do this step now.",

  ready_title: "Have these two things ready",
  ready_words: "The setup words, from the file",
  ready_words_where: "on the computer that ran setup. The last lines of setup show where.",
  // Right after setup the terminal itself takes the place of the words.
  ready_terminal: "The terminal that ran setup. Leave it open: it asks you to confirm your passkey.",
  ready_passkey: "A place for your passkey: Touch ID, Windows Hello, your phone, a password manager or a security key.",

  found_title: (first: boolean) => `What the ${first ? "first" : "last"} scan found`,
  check: ({ grade, says, times }: FoundCheck) =>
    `${count(times)} ${grade}: ${says ?? `${times === 1 ? "a problem" : "problems"} that Warden names after this step`}.`,
  some: (shown: number, all: number) => `These are ${shown} of ${all} checks. You see the others after this step.`,
  also: (own: Numbers, atLeast: boolean) =>
    grades(own) === "" ? "" : `Also ${atLeast ? "at least " : ""}${grades(own)}.`,
  also_alerts: (alerts: Numbers) => (grades(alerts) === "" ? "" : `From GuardDuty: ${grades(alerts)}.`),

  setup_title: "Setup is still running",
  setup_wait: "Wait until the computer that runs setup says that it is finished. This page changes by itself.",
  setup_away: "You can close this page and open it again later.",
  setup_next: "The next step here is the first signature: you make yourself the approver with a passkey.",

  owner_title: (owner: string) => `Waiting for ${owner}`,
  owner_only: (owner: string) => `Only ${owner} can do the last step of the setup. Ask them to sign in.`,
});

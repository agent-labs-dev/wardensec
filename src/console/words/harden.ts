import { failureCopy } from "./failure-copy.js";
// (item 5, A3.4): the words of the Harden page. Pages import these; they hold no sentences of their own.

import type { HardenView, RefuterState } from "../model/cases.js";

export const HARDEN_TITLE = "Harden";
export const HARDEN_LEDE =
  "Review the evidence for each proposal. You decide which changes to sign and which fixes to apply yourself.";

/** What each kind is called on its row. */
export const KIND_HEADINGS: Readonly<Record<HardenView["kind"], string>> = Object.freeze({
  suppression: "Quiet a finding",
  "rule.tighten": "Tighten a rule",
  "rule.draft": "Review a draft rule",
  "rule.instance": "Add a rule instance",
  "posture.fix": "Fix your account",
});

/** What a signature does, per kind, word for word. */
export const SIGNATURE_DOES: Readonly<Record<HardenView["kind"], string>> = Object.freeze({
  suppression:
    "A signature quiets the finding for the days shown, and it comes back loud when they end. It makes Warden quieter, so it is the one kind that can hide something.",
  "rule.tighten":
    "A signature changes the setting to the value shown. It makes Warden louder: it will raise more, never fewer.",
  "rule.draft": "Open the draft to check its conditions and preview the matches. Only an approver can sign the rule.",
  "rule.instance": "A signature would add one more instance of the rule. This kind cannot be signed yet.",
  "posture.fix":
    "Nothing to sign here. Warden never changes your account: apply the fix yourself, and the finding closes on the next run.",
});

export const REFUTER_WORDS: Readonly<Record<RefuterState, string>> = Object.freeze({
  checked: "Checked: code confirmed the cited facts and found no counter-evidence.",
  contested: "Contested: code found evidence against this proposal.",
  not_checked: "Not checked: no second review ran on this proposal.",
});
export const NOT_CROSS_CHECKED =
  "Not cross-checked: the review returned no verdict. Review the cited facts before signing.";

export const COUNTER_TICK = "I read the counter-evidence";
export const COUNTER_NOTE =
  "Signing a contested proposal needs the tick box. The scheduled scan is part of what you sign, so the record says you read it.";

export const WHY_HEAD = "Why";
export const NO_WHY = "No statement is attached to this proposal.";

export const replayWords = (n: number): string =>
  n === 0
    ? "Replayed over the last 30 days: it would have raised nothing more."
    : `Replayed over the last 30 days: it would have raised ${n} more ${n === 1 ? "finding" : "findings"}.`;

export const tightenWords = (setting: string, value: number): string => `Set ${setting} to ${value}.`;

export const suppressWords = (days: number): string => `Quiet it for ${days} ${days === 1 ? "day" : "days"}.`;

export const COUNTER_WORDS = (kinds: readonly string[]): string =>
  `Code confirmed ${kinds.length} counter-${kinds.length === 1 ? "fact" : "facts"}.`;

export const FINDINGS_HEAD = "Findings it would quiet";
export const MORE_FINDINGS = (n: number): string => `${n} more, open the proposal's findings on the Findings page.`;

export const SIGN_REASON = "Why (one line, up to 200 characters)";
export const SIGN_REVIEW = "Review before you sign";

export const NO_PROPOSALS = "The agents propose nothing right now.";
export const NOT_READ = failureCopy`The console could not read the agents' proposals just now. Nothing here says there are none. The agent record request failed. Review the latest run in Agents.`;
export const NOT_RUNNING = failureCopy`The agents are not running yet, so there are no proposals. Nothing here says your accounts are safe.`;
export const RISKS_LINK = "Proposals";

/** The kinds a signature acts on; a posture fix is applied by a person, and an added rule instance cannot be signed yet. */
export const SIGNABLE_KINDS: ReadonlySet<HardenView["kind"]> = new Set(["suppression", "rule.tighten"]);

/** Risks' link to Harden, counted by what each proposal asks: "Proposals: 1 to sign, 2 to apply yourself". */
export function risksLinkWords(kinds: readonly HardenView["kind"][]): string {
  const sign = kinds.filter((k) => SIGNABLE_KINDS.has(k)).length;
  const apply = kinds.filter((k) => k === "posture.fix").length;
  const other = kinds.length - sign - apply;
  const parts = [
    ...(sign === 0 ? [] : [`${sign} to sign`]),
    ...(apply === 0 ? [] : [`${apply} to apply yourself`]),
    ...(other === 0 ? [] : [`${other} to read`]),
  ];
  return parts.length === 0 ? RISKS_LINK : `${RISKS_LINK}: ${parts.join(", ")}`;
}

// The words for a covering log source Warden did not read in full: never "went dark", which names a stop. A case
// is named by its headline, which goes between the two halves of `notRead` and `uncovered`. Nothing here asks for a
// signature unless the case holds a response a person can sign.

import { trailWindow } from "./when.js";
export const BLIND_WORDS = {
  notRead: [
    "was not read in full by this check. Coverage is incomplete. Review Runs. Warden cannot vouch for what the actors in ",
    " did in the part it did not read.",
  ],
  uncovered: ["Warden read no log source that covers every actor of ", ", so it cannot vouch for what they did."],
  headline: (sources: string): string =>
    `${sources} covering open cases were not read in full; Warden cannot vouch for everything their actors did. Coverage is incomplete. Check log reads in Runs.`,
  // Not read in full is not a stop: nothing is there for a person to turn back on.
  notOff:
    "Nothing was turned off: the source was not read in full, so calls from the part it did not read may be missing. Coverage is incomplete. Check log reads in Runs.",
  capped:
    "Nothing was turned off: the read stopped at its page budget before it reached back that far, so calls from that part may be missing.",
  signUnread: "Until the source is read in full, sign the case's response from what Warden could see.",
  signCapped: "Until a check reads that part, sign the case's response from what Warden could see.",
  needs: "Warden did not read in full a log source this case relies on.",
  snapshot:
    "A log source that covers an open case was not read in full. Coverage is incomplete. Check log reads in Runs.",
  // A check as Runs names it, by its kind and its start.
  check: (kind: "change_check" | "full_scan", started: string): string =>
    `${kind === "change_check" ? "change check" : "full scan"} of ${started}`,
  // A case a check decided again without reading its calls again: the page shows what an earlier check read.
  earlier: (check: string, from: string, to: string): string =>
    `The ${check} read events from ${from} to ${to} and did not read this case's calls again, so what is shown is from an earlier check.`,
  earlierNone: (check: string): string =>
    `The ${check} read no events where this case's calls were made, so what is shown is from an earlier check.`,
  again: (check: string, from: string, to: string): string =>
    `The ${check} read this case's calls again; it read events from ${from} to ${to}, so the case's records from outside that read are from an earlier check.`,
  againNone: (check: string): string =>
    `The ${check} read this case's calls again but no events where some of the case's other records were made, so those records are from an earlier check.`,
  isEarlier: (words: string): boolean => words.startsWith("The ") && words.endsWith(" from an earlier check."),
  // A covering source that stopped and is logging again: the gap, once, however many sources shared it. While one of
  // them is dark again, the line says only what may be missing.
  gap: (from: string, to: string, more: number, ref: string, dark = false): string =>
    `was off from ${trailWindow(from, to)}${more === 0 ? "" : `, with ${more} more log ${more === 1 ? "source" : "sources"} over the same time`}; ${dark ? "" : "it is logging again, but "}Warden may not have every call the actors in case ${ref} made in that gap.${dark ? "" : " Nothing needs turning back on."}`,
  // A start that ended a dark window, as the case's timeline step: the call, then who made it.
  restarted: ["The call ", " started the trail again; ", " made it, and Warden reads the trail's calls from then on."],
  // A gap line told while its source logged, once that source is dark again; and back.
  gapDarkAgain: (words: string): string =>
    words.replace("; it is logging again, but Warden", "; Warden").replace(" Nothing needs turning back on.", ""),
  gapBackAgain: (words: string): string =>
    words.includes("it is logging again") || !words.includes("; Warden may not have")
      ? words
      : `${words.replace("; Warden may not have", "; it is logging again, but Warden may not have")} Nothing needs turning back on.`,
} as const;

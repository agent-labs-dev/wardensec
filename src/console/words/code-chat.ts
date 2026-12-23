import { type Estate, say } from "../model/cases.js";
import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";
import { isoSecondWords } from "./when.js";

export const EXAMPLES = {
  case: "What happened in case <case name or ID>?",
  role: "Tell me about role <name>",
  creator: "Who created role <name>?",
  identity: "Tell me about identity <name>",
  attacks: "Is anything attacking us now?",
  events: "What changed in the last hour?",
  coverage: "What is the coverage?",
  remediation: "How do I fix finding <finding ID>?",
  costs: "What does Warden cost to run?",
  advisory: "Are we affected by <advisory ID>?",
  help: "Help",
};
export const CODE_CHAT_PROMPTS = [EXAMPLES.attacks, EXAMPLES.events, EXAMPLES.coverage, EXAMPLES.costs];
export const CODE_CHAT_DESCRIPTION =
  "Fixed questions answered from your install's records. Signed decisions are in the Ledger.";
export const caseQuestion = (id: string) => `What happened in case ${id}?`;
export const findingQuestion = (id: string) => `How do I fix finding ${id}?`;
export const ID_QUESTIONS = {
  caseId: { label: "Case ID", pattern: /^(?:k\/)?(?:[0-9a-fA-F]{8,12}|[0-9a-fA-F]{64})$/, question: caseQuestion },
  findingId: { label: "Finding ID", pattern: /^(?:f\/)?[1-9A-HJ-NP-Za-km-z]{10}$/, question: findingQuestion },
};
export const LOOKUP_WORDS = {
  heading: "Look up a record by ID",
  submit: "Look up",
};
export const W = {
  recorded_only: "Answers come from recorded evidence. Investigation models do not receive your questions.",
  unknown: "That question is outside what Chat answers.",
  casesLink: "Open Cases for the list of readable cases.",
  caseMiss: "No matching case in the record.",
  caseOpened: (id: string, at: string) => `Case ${id} opened at ${isoSecondWords(at)}.`,
  noOpenCases: "The last case record has no active or suspected cases.",
  moreCases: "Open Cases to see the rest.",
  caseMany: "More than one case matches. Use a longer case ID.",
  caseState: (status: string, at: string) => say`Case status: ${status}. Last updated at ${isoSecondWords(at)}.`,
  identityMiss: "No matching identity in the case records.",
  identityMany: "More than one identity has that name. See the matching cases.",
  creatorMiss: "No role creation with a recorded caller matches that name.",
  creatorMany: "More than one recorded role creation matches that name.",
  created: (caller: Estate, role: Estate, at: string) => say`${caller} created role ${role} at ${isoSecondWords(at)}.`,
  seen: (what: string, name: Estate, at: string) =>
    say`${what} ${name} was last seen in this case at ${isoSecondWords(at)}.`,
  seenInTimeline: (name: Estate, at: string) => say`${name} appears on the case timeline at ${isoSecondWords(at)}.`,
  behind: "The case record is behind. More recent activity may be missing.",
  record: (at: string) => `Record from ${isoSecondWords(at)}.`,
  noEvents: "No case events in that window in the available record.",
  afterRecord: "The record does not cover the rest of the requested window.",
  limitedEvents: (n: number) => `Showing ${n} case openings and recent recorded events from that window.`,
  snapshotUnread: readFailures.caseRecord("incomplete"),
  snapshotNone: failureCopy`No case record has reached the console yet.`,
  coverageNone: "No coverage receipts in the record.",
  accountsUnread: "The account read totals could not be read. The coverage read failed. Review the scan in Runs.",
  rulesUnread: "The rule summary could not be read. The rules request failed. Open Rules.",
  noBoard: "No full scan has recorded a finding board yet.",
  verificationFailed: "Chat could not verify the answer's sources.",
  rateLimited: (n: number) => `That is more than ${n} questions in a minute. Wait a few seconds and ask again.`,
  coverageUnread: "Coverage receipts could not be read. The coverage read failed. Review the scan in Runs.",
  findingNone: "No matching finding in the scan records.",
  findingUnread: "The finding records could not be read. The findings request failed. Open the scan in Runs.",
  hourlyUnread:
    "The latest change check could not be read. The guidance is from the full scan. The change check returned no usable results. Review Runs.",
  findingSnapshotUnread: readFailures.caseUpdate("incomplete"),
  noFix: "This finding has no recorded fix instructions.",
  spendUnread: "The record of AI spend could not be read. The cost request failed. Open Agents to retry.",
  noSpend: "No record of AI spend has reached the console yet.",
  inventoryUnread:
    "The install inventory could not be read. The inventory request failed. Check the latest full scan in Runs.",
  costNone: "No install cost estimate is recorded.",
  total: (usd: string) => `About ${usd} a month, estimated.`,
  spend: (usd: string, cap: string, at: string) =>
    `AI spend on the day of the record, as of ${isoSecondWords(at)}: ${usd} of the ${cap} daily cap.`,
  noDate: "The record does not give an observation time.",
};

export const CODE_CHAT_UNAVAILABLE = "Record questions need a verified record. Reload the case.";

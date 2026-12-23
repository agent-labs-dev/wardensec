import { failureCopy } from "./failure-copy.js";
// The words a test run's signed records are refused with when the console drafts them (authority/proof-forms.ts): one
// closed code and one plain sentence each. The three the signing path owes the public log are `proof_seal_mismatch`,
// `proof_rig_statement` and `proof_publish_early`; `proof_not_test_run` is what `authority submit` and offline signing
// refuse; the rest say which record is missing or unreadable.

export const PROOF_FORM_WORDS = Object.freeze({
  bad_form: "The form is not a test run record the console can draft, so nothing was drafted.",
  no_order: "No signed order for that test run is in effect, so there is no statement to sign for it.",
  already_signed: "That test run's statement is already signed, and a run's statement is signed once.",
  proof_seal_mismatch:
    "This statement does not match the order it names: its run, its script, its order record or its window differ, so it was not offered for signing.",
  no_statement: "No signed statement is at that record, so there is nothing to publish.",
  statement_differs: "This statement is not the one signed at that record, so it was not offered for publishing.",
  proof_rig_statement:
    "This statement comes from a build with shortened test waits, and a statement from such a build is never published.",
  proof_publish_early:
    "This publication has not finished its 1-hour wait, during which it can still be cancelled, so it does not go to the public log yet.",
  proof_not_test_run:
    "This record is not a test run record as the console drafts it (one account, one Region, no cluster, the trail, the longest scan interval, a one-dollar ceiling and the fixed note), so it is not signed or sent.",
  no_publication: "No publication is at that record, so there is nothing to take back.",
  taken_back: "That publication is already taken back.",
  unread: failureCopy`Check the signed record in Health to verify the copy required for this draft.`,
} as const);

export type ProofFormRefusal = keyof typeof PROOF_FORM_WORDS;

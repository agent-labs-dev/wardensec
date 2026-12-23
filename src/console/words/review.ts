// The words of the page a keeper reads before signing and of the page that says the signature was recorded.

export const REVIEW_WORDS = Object.freeze({
  title: "Review before you sign",
  /** A setting's value before and after, each formatted as the Settings row formats it. */
  from_to: (before: string, after: string) => `From ${before} to ${after}.`,
  keepers: (n: number) => (n <= 1 ? "One approver must sign: you." : `${n} approvers must sign, you among them.`),
  why: "Why",
  open_signer: "Open the signer",
  signer_note:
    "The signer is a separate page. It works these words out again from the record itself, and your passkey signs exactly the record it shows.",
  exact: "Show the exact record",
  decision_words: "Check words for this decision",
  install_words: "Install check words",
  if_first: "If someone signs first",
  floating: "This decision takes the next free place; it never needs signing again.",
  re_sign: "You will be asked to look again and sign again.",
  recorded_title: "Recorded",
  recorded: (seq: number) => `The ledger writer wrote this decision at position ${seq}.`,
  recorded_words_label: "Its check words:",
  row_now: "The setting now",
  back_to_row: (headline: string) => `Back to ${headline} in Settings`,
  back_settings: "Back to Settings",
  back_parameters: "Back to Install › Parameters",
  back_now: "Back to Home",
  read_back: "Read it back",
  /** A notary refusal over one header field the console and the ledger writer were set up with differently. */
  mismatch: (what: string, field: string) =>
    `The ledger writer did not record this ${what}: it is set up for another ${field} than this record names, which is the one this console was set up with. The two read their settings from different places. Nothing of it was written.`,
  /** The ledger bucket refused the record's write, with this AWS error code. */
  store_put: (what: string, code: string) =>
    `The ledger writer did not record this ${what}: unavailable. The ledger's storage refused the write (${code}). Nothing of it was written. The ledger writer's log names the same code. Check the ledger writer log before retrying.`,
  mismatch_field: Object.freeze({
    foreign_instance: (v: string) => `install (this record names install ${v})`,
    foreign_account: (v: string) => `AWS account (this record names ${v})`,
    wrong_generation: (v: string) => `ledger generation (this record names generation ${v})`,
  }),
});

/** Settings anchors for the Recorded page. */
export const BACK_SECTION: Readonly<Record<string, string>> = {
  "witness.test": "s-email-tests",
  "witness.channels": "alerts",
  "secret.stage": "alerts",
  "recovery.set": "people",
  "trust.restrict": "people",
  suppress: "exceptions",
  accept_class: "exceptions",
  revoke: "exceptions",
  "pass.extend": "exceptions",
  "license.install": "licence",
  "keeper.invite": "people",
  "keeper.accept": "people",
  "keeper.confirm": "people",
  "keeper.remove": "people",
  "credential.add": "people",
  "credential.revoke": "people",
  "credential.freeze": "people",
  "quorum.set": "people",
  "people.set": "people",
};

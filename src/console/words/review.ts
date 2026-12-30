// The words of the page a keeper reads before signing and of the page that says the signature was recorded.

export const REVIEW_WORDS = Object.freeze({
  title: "Review before you sign",
  /** A setting's value before and after, each formatted as the Settings row formats it. */
  from_to: (before: string, after: string) => `From ${before} to ${after}.`,
  keepers: (n: number) => (n <= 1 ? "One approver must sign: you." : `${n} approvers must sign, you among them.`),
  why: "Why",
  open_signer: "Open the passkey page",
  signer_note:
    "The passkey page works these words out again from the record itself. Your passkey signs exactly the record it shows.",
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
  // After the first signature
  first_title: "Done. You are the approver.",
  first_next: "See what Warden found",
  spare_title: "Do this today: add a second passkey",
  spare_why: "If you lose your only passkey, the only way back is to remove Warden and install it again.",
  spare_link: "Add a second passkey",
  fake_title: "How to spot a fake Warden mail",
  fake_text:
    "Warden ends its reports and alarms with these six words. If they are missing or different, do not trust the mail.",
  details_title: "Details of your signature",
  /** A notary refusal over one header field the console and the ledger writer were set up with differently. */
  mismatch: (what: string, field: string) =>
    `This ${what} was not recorded: the console and the ledger writer are set up for a different ${field}. Check Install › Parameters before retrying.`,
  /** The ledger bucket refused the record's write, with this AWS error code. */
  store_put: (what: string, code: string) =>
    `This ${what} was not recorded: ledger storage refused the write (${code}). Check the wardensec-authority-notary log in CloudWatch before retrying.`,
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

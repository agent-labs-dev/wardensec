// Imports nothing: the setup program reads a stored case without rules.

export const EMBER_TARGET_FIELD = "ember.target";

/** Every title of a finding about a decoy: a stored case that says one of them speaks of a decoy. */
export const DECOY_TITLES: readonly string[] = [
  "Decoy access key used",
  "Decoy role assumed",
  "Decoy parameter read",
  "Decoy secret read",
  "Decoy KMS key used",
  "Decoy looked up by name",
  "Decoy shows a use the trail did not",
  "Decoy changed or removed",
  "Decoy no longer as registered",
  "A request involving a decoy was refused",
];

/** In the place of a decoy's name: a decoy works only while nobody can tell which thing it is (runbook R-23). */
export const DECOY = "one of your decoys";
export const WITH_DECOY = `someone with ${DECOY}`;
/** Where the record does not tell whether the caller had the decoy or called on it. */
export const TOUCHED_DECOY = `someone who touched ${DECOY}`;

export const saysDecoy = (text: string): boolean => DECOY_TITLES.some((title) => text.startsWith(title));

export const aboutDecoy = (finding: { readonly rule_id: string }): boolean => finding.rule_id === "V-045";

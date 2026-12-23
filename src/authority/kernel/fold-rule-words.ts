import type { FoldRule } from "./fold-rules.js";

// What each declared fold rule changes, in one sentence, as the signer page and the console say it: the only place
// a rule's plain words are written. The kernel's rule names themselves live in fold-rules.ts (FOLD_RULES).

/** What turning rules on forecloses, as the signer page and the Version page both say it, in one sentence. */
export const FOLD_RULES_FORECLOSE =
  "After this, the install cannot return to a release without these rules, so validate the upgrade first and turn the rules on after.";

export const FOLD_RULE_WORDS: Readonly<Record<FoldRule, string>> = Object.freeze({
  cap_unattested:
    "A new passkey whose maker cannot be checked counts as a synced passkey rather than one bound to its device, so it does not count where a device-bound passkey is required.",
  last_credential:
    "Removing the last passkey that can still approve is refused, so signing can never remove an install's last way to approve.",
  model_target_v1: "Approvers can sign each investigation lane's model, route, permissions and usage limits.",
});

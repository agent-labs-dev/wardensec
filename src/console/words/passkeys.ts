import { ALL_KEEPER_KEYS_LOST } from "../../model/recovery-words.js";
import { readFailures } from "./read-failures.js";

// Passkey words read from the authority ledger: an unread ledger is never "no passkey yet"; a keeper only the ledger
// lists adds a key here and removes one there.

export const PASSKEY_WORDS = Object.freeze({
  registration: "Passkey registration",
  ledger_unread: readFailures.passkeys("incomplete"),
  ledger_only:
    "Your passkeys are held in the authority ledger: adding one here drafts the change, and a passkey you already hold signs it. Remove one from",
  ledger_only_link: "Settings, Your passkeys",
  ledger_only_where: "Where the new passkey will live",
  sign_in_heading: "Console sign-in passkey",
  sign_in_action: "Add a sign-in passkey",
  sign_in_note:
    "Use a passkey to sign in to the console. Keep your password and authenticator app as a backup. Decisions use a separate signing passkey.",
  sign_in_off: "Passkey sign-in is off on this install; sign in with your password and authenticator app.",
});

export const PASSKEY_RECOVERY_TOKEN = "{{PASSKEY_RECOVERY}}";

export function passkeyRecoveryWords(waitDays: number | null): readonly [string, string] {
  const wait =
    waitDays === null
      ? readFailures.recoveryWait("incomplete")
      : `The recorded wait for a recovery claim is ${waitDays} ${waitDays === 1 ? "day" : "days"}.`;
  return [
    `Recovery by commitment is not offered in this release. ${wait}`,
    `Use a spare passkey to revoke the lost one. If another approver still has a passkey, they can arrange removal and invite you again. ${ALL_KEEPER_KEYS_LOST}`,
  ];
}

import { ADD_SPARE_PASSKEY, ALL_KEEPER_KEYS_LOST } from "../../model/recovery-words.js";

export const FIRST_SIGNATURE_WORDS = Object.freeze({
  terminalReview: "The terminal shows the terms and the passkey being enrolled before they take effect.",
  action: "Make a passkey and sign",
  draft: "Check words for this record (draft)",
  install: "Install check words",
  // one passkey is enough; the one warning at the first signature names the way back.
  lede: `Compare the check words with the console, then sign. ${ADD_SPARE_PASSKEY} ${ALL_KEEPER_KEYS_LOST}`,
  sign_unproven: "Sign with this passkey",
  first_passkey_receipt: "This passkey now belongs to the first approver. Fingerprint",
  passkey_shape: "the passkey answered out of shape",
  passkey_uncheckable: "this device made a key Warden cannot check. Use another passkey",
  passkey_missing_key: "this browser does not say which key it made",
  recorded: (position: number) => `Recorded at position ${position}.`,
});

import type { KeyClass } from "./webauthn.js";

// How a key is shown. The model of a verified key is added where the fold knows it.
export const KEY_CLASS_WORDS: Readonly<Record<KeyClass, string>> = {
  synced: "Synced passkey (password manager or keychain)",
  device_bound: "Passkey on one device (as the key reports)",
  attested_hardware: "Hardware key, verified",
};

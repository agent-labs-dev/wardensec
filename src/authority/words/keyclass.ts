// The key-class words table.

import { KEY_CLASS_WORDS } from "../kernel/key-class-words.js";
import type { KeyClass } from "../kernel/webauthn.js";

/** How each class is shown (2.1 "Shown as"): the warrant's words, the same strings. */
export const KEY_CLASS_LABELS: Readonly<Record<KeyClass, string>> = KEY_CLASS_WORDS;

/** The short form a mail line uses: "signed by K-3f, synced passkey". */
export const KEY_CLASS_SHORT: Readonly<Record<KeyClass, string>> = Object.freeze({
  synced: "synced passkey",
  device_bound: "passkey on one device",
  attested_hardware: "hardware key",
});

/** 2.4: the one sentence each badge links to, of what someone needs to sign as this approver. */
export const KEY_CLASS_NEEDS: Readonly<Record<KeyClass, string>> = Object.freeze({
  synced:
    "To sign as this approver, someone needs the password-manager or keychain account, or a device signed in to it, and its unlock.",
  device_bound: "Someone needs that device and its unlock. Warden cannot prove the key stays on one device.",
  attested_hardware: "Someone needs that physical key and its PIN.",
});

/** The fragment id each badge links to, where its sentence is. */
export function keyClassAnchor(cls: KeyClass): string {
  return `key-class-${cls}`;
}

/** A class as shown; a verified hardware key names its model, and no other class ever claims one. */
export function keyClassLabel(cls: KeyClass, model: string | null = null): string {
  const label = KEY_CLASS_LABELS[cls];
  return cls === "attested_hardware" && model !== null && model !== "" ? `${label}: ${model}` : label;
}

/** Red team L5: the floor form's warning beside a floor value that the key itself reports. */
export const FLOOR_NOTE: Readonly<Partial<Record<KeyClass, string>>> = Object.freeze({
  device_bound: "as the key reports: software can claim this",
});

/** 2.2: the spare offer's button. */
export const SPARE_BUTTON = "Add a spare passkey";

/** 2.2: the one trap of a spare, and the words for the excludeCredentials refusal when it happens. */
export const SPARE_TRAP =
  "This password manager already holds a Warden key for this install. A spare must live somewhere else: your phone's keychain, another password manager, or a hardware key. If this vault is shared with another approver, you two are one approver to Warden.";

/** 2.2: a key the keeper said is hardware, that returned no verifiable chain. */
export const NOT_PROVEN = "This key did not prove its model. It is recorded as a passkey on one device.";

/** Red team L3: the WebAuthn user name, so the vault item explains itself beside the website's own passkey. */
export const PASSKEY_NAME_PREFIX = "Warden approvals: ";

export function passkeyUserName(install: string): string {
  return `${PASSKEY_NAME_PREFIX}${install}`;
}

/** A passkey that has signed nothing but its enrolment. */
export const NEVER_USED = "has signed nothing since it was enrolled";

/** The quarterly check offered beside a passkey that has never signed. */
export const SPARE_CHECK =
  "Sign one small change with this spare once a quarter. A spare that was not enrolled properly fails on its first use, and this way you find out before you need it.";

/** 2.3: a synced key reported a counter that did not rise. */
export const SYNCED_COPY = "used from more than one device";

/** 2.1: BS turned on after enrolment, from the LastModified it was first seen at. */
export function backedUpSince(ms: number): string {
  return `backed up since ${new Date(ms).toISOString().slice(0, 10)}`;
}

export interface CredentialUse {
  /** LastModified of the latest record this passkey signed that the fold accepted, or null when it never signed. */
  readonly last_used_at: number | null;
  readonly synced_copy_seen: boolean;
  readonly backed_up_since: number | null;
}

/**
 * What a credential's use says, in order: no change signed yet and, for a spare (its keeper holds another), the check;
 * more than one device; backed up since. A keeper's only passkey is no spare, so it gets no spare's check.
 */
export function credentialNotes(c: CredentialUse, spare = true): readonly string[] {
  const out: string[] = [];
  if (c.last_used_at === null) out.push(...(spare ? [NEVER_USED, SPARE_CHECK] : [NEVER_USED]));
  if (c.synced_copy_seen) out.push(SYNCED_COPY);
  if (c.backed_up_since !== null) out.push(backedUpSince(c.backed_up_since));
  return out;
}

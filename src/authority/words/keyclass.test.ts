import { describe, expect, it } from "vitest";
import { DAY, iso, keeperId, Ledger, MIN, newKey } from "../../testing/authority-ledger.js";
import { WARRANT_DATA } from "../kernel/describe.js";
import { fold } from "../kernel/fold.js";
import { KEY_CLASSES } from "../kernel/webauthn.js";
import {
  backedUpSince,
  credentialNotes,
  FLOOR_NOTE,
  KEY_CLASS_LABELS,
  KEY_CLASS_NEEDS,
  KEY_CLASS_SHORT,
  keyClassAnchor,
  keyClassLabel,
  NEVER_USED,
  NOT_PROVEN,
  PASSKEY_NAME_PREFIX,
  passkeyUserName,
  SPARE_BUTTON,
  SPARE_CHECK,
  SPARE_TRAP,
  SYNCED_COPY,
} from "./keyclass.js";

// One words table for the key class, the spare offer, the
// excludeCredentials refusal, the passkey's user name and a credential's use. Every keeper surface takes its words from
// here, and the warrant's own key-class words are the same strings.

describe("the key-class words table", () => {
  it("is total over the kernel's classes, and its labels are the warrant's", () => {
    for (const c of KEY_CLASSES) {
      expect(KEY_CLASS_LABELS[c]).toBe(WARRANT_DATA.key_class_words[c]);
      expect(KEY_CLASS_NEEDS[c].length).toBeGreaterThan(0);
      expect(KEY_CLASS_SHORT[c].length).toBeGreaterThan(0);
      expect(keyClassAnchor(c)).toMatch(/^key-class-[a-z_]+$/);
    }
    expect(Object.keys(KEY_CLASS_NEEDS).sort()).toEqual([...KEY_CLASSES].sort());
  });

  it("says each key class cleanly, with the verified model for hardware", () => {
    expect(keyClassLabel("synced")).toBe("Synced passkey (password manager or keychain)");
    expect(keyClassLabel("device_bound")).toBe("Passkey on one device (as the key reports)");
    expect(keyClassLabel("attested_hardware")).toBe("Hardware key, verified");
    expect(keyClassLabel("attested_hardware", "Security Key NFC")).toBe("Hardware key, verified: Security Key NFC");
    // A model is never claimed for a class whose model was not proven.
    expect(keyClassLabel("device_bound", "Security Key NFC")).toBe("Passkey on one device (as the key reports)");
  });

  it("links each badge to the one sentence of what an attacker needs", () => {
    expect(KEY_CLASS_NEEDS.synced).toBe(
      "To sign as this approver, someone needs the password-manager or keychain account, or a device signed in to it, and its unlock.",
    );
    expect(KEY_CLASS_NEEDS.device_bound).toBe(
      "Someone needs that device and its unlock. Warden cannot prove the key stays on one device.",
    );
    expect(KEY_CLASS_NEEDS.attested_hardware).toBe("Someone needs that physical key and its PIN.");
  });

  it("carries the floor form's warning for a device-bound floor (L5)", () => {
    expect(FLOOR_NOTE.device_bound).toBe("as the key reports: software can claim this");
    expect(FLOOR_NOTE.synced).toBeUndefined();
  });

  it("has the spare offer, its one trap, and the excludeCredentials refusal in the same words", () => {
    expect(SPARE_BUTTON).toBe("Add a spare passkey");
    expect(SPARE_TRAP).toBe(
      "This password manager already holds a Warden key for this install. A spare must live somewhere else: your phone's keychain, another password manager, or a hardware key. If this vault is shared with another approver, you two are one approver to Warden.",
    );
    expect(NOT_PROVEN).toBe("This key did not prove its model. It is recorded as a passkey on one device.");
  });

  it("names the passkey after the install, so the vault item explains itself (L3)", () => {
    expect(PASSKEY_NAME_PREFIX).toBe("Warden approvals: ");
    expect(passkeyUserName("acme-prod")).toBe("Warden approvals: acme-prod");
  });

  it("says a credential's use: never used with a quarterly check, more than one device, backed up since", () => {
    const at = Date.UTC(2026, 9, 5, 12, 0, 0);
    expect(credentialNotes({ last_used_at: null, synced_copy_seen: false, backed_up_since: null })).toEqual([
      NEVER_USED,
      SPARE_CHECK,
    ]);
    // A keeper's only passkey, the one that enrolled at the first signature, is no spare: never "never used".
    expect(credentialNotes({ last_used_at: null, synced_copy_seen: false, backed_up_since: null }, false)).toEqual([
      NEVER_USED,
    ]);
    expect(NEVER_USED).not.toContain("never");
    expect(credentialNotes({ last_used_at: at, synced_copy_seen: true, backed_up_since: at })).toEqual([
      SYNCED_COPY,
      backedUpSince(at),
    ]);
    expect(backedUpSince(at)).toBe("backed up since 2026-10-05");
  });
});

describe("a credential's use, as the fold records it", () => {
  it("a spare that has never signed has no use; the key that signs does", () => {
    const L = new Ledger();
    const k = keeperId(1);
    const a = newKey(k);
    const spare = newKey(k);
    L.genesis([a, spare]);
    const before = fold(L.input(), L.now()).roster.keepers[0]?.credentials ?? [];
    expect(before.map((c) => c.last_used_at)).toEqual([null, null]);
    // A keeper invite, signed by the first passkey alone.
    L.put(
      "keeper.invite",
      k,
      {
        person: { keeper_id: keeperId(2), email_hmac: "b".repeat(64), display: "CD" },
        expires: iso(L.t + 6 * DAY),
      },
      { key: a },
    );
    const after = fold(L.input(), L.now(2 * MIN)).roster.keepers[0]?.credentials ?? [];
    const used = after.find((c) => c.credential_id === a.credential_id);
    const idle = after.find((c) => c.credential_id === spare.credential_id);
    expect(idle?.last_used_at).toBeNull();
    expect(typeof used?.last_used_at).toBe("number");
  });
});

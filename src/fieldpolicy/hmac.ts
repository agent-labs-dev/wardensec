import { createHmac } from "node:crypto";
import {
  ConfigInvalidError,
  decodeHmacKey,
  type FingerprintKeyId,
  fingerprintKeyIdOf,
  type KeyedHash,
  type ScannerSecrets,
} from "../model/index.js";

// Every keyed hash = HMAC-SHA256(fingerprint_hmac_key, value)[0:32] (D15): stable across runs, non-reversible without
// the key, never rendered. One persistent key; a previous key rides along for exactly one run during rotation so
// consumers can re-bind suppressions and aggregates.

export const MIN_KEY_BYTES = 32;

export function keyedHash(key: Uint8Array, value: string | Uint8Array): KeyedHash {
  if (key.byteLength < MIN_KEY_BYTES) {
    throw new ConfigInvalidError("CONFIG_INVALID", "fingerprint_hmac_key", [
      { path: "fingerprint_hmac_key", message: `key shorter than ${MIN_KEY_BYTES} bytes` },
    ]);
  }
  return createHmac("sha256", key).update(value).digest("hex").slice(0, 32);
}

export interface KeyedHashPair {
  current: KeyedHash;
  prev?: KeyedHash;
}

// Holds the key material off any enumerable property so a logged or serialised keyring shows ids only.
export class Keyring {
  readonly keyId: FingerprintKeyId;
  readonly prevKeyId: FingerprintKeyId | undefined;
  readonly #current: Uint8Array;
  readonly #prev: Uint8Array | undefined;

  constructor(current: Uint8Array, prev?: Uint8Array) {
    if (current.byteLength < MIN_KEY_BYTES || (prev !== undefined && prev.byteLength < MIN_KEY_BYTES)) {
      throw new ConfigInvalidError("CONFIG_INVALID", "fingerprint_hmac_key", [
        { path: "fingerprint_hmac_key", message: `keys must be at least ${MIN_KEY_BYTES} bytes` },
      ]);
    }
    this.#current = Uint8Array.from(current);
    this.#prev = prev === undefined ? undefined : Uint8Array.from(prev);
    this.keyId = fingerprintKeyIdOf(this.#current);
    this.prevKeyId = this.#prev === undefined ? undefined : fingerprintKeyIdOf(this.#prev);
  }

  get rotating(): boolean {
    return this.#prev !== undefined;
  }

  hash(value: string | Uint8Array): KeyedHash {
    return keyedHash(this.#current, value);
  }

  hashPrev(value: string | Uint8Array): KeyedHash | undefined {
    return this.#prev === undefined ? undefined : keyedHash(this.#prev, value);
  }

  hashBoth(value: string | Uint8Array): KeyedHashPair {
    const prev = this.hashPrev(value);
    return prev === undefined ? { current: this.hash(value) } : { current: this.hash(value), prev };
  }

  toJSON(): { key_id: FingerprintKeyId; prev_key_id?: FingerprintKeyId } {
    return this.prevKeyId === undefined ? { key_id: this.keyId } : { key_id: this.keyId, prev_key_id: this.prevKeyId };
  }
}

export function keyringFromSecrets(
  secrets: Pick<ScannerSecrets, "fingerprint_hmac_key" | "fingerprint_hmac_key_prev">,
): Keyring {
  const prev = secrets.fingerprint_hmac_key_prev;
  return new Keyring(decodeHmacKey(secrets.fingerprint_hmac_key), prev === undefined ? undefined : decodeHmacKey(prev));
}

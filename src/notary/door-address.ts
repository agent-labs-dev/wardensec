import { channelFingerprint, type GenesisFacts } from "../authority/kernel/genesis.js";
import { parseStrict } from "../authority/kernel/strictjson.js";
import { readOpeningFile } from "./opening.js";

// The address behind a door. The ledger holds a person as an `email_hmac` and never the address; the gate needs the
// address once, to create the person's Cognito user. So the invite form sends the typed address with the decide call,
// and the notary, once the record has landed, writes it write-once (`If-None-Match: *`) to `door/<record_sha256>.json`
// in the release bucket, where `record_sha256` is the sha256 of the record's canonical body. The bucket policy lets
// only the notary write that prefix and only the gate read it. The gate reads it when the record is effective and
// creates the user only if the address hashes, under the people key, to the record's own `email_hmac`
// (src/gate/door.ts); anything else is GATE_DOOR_ADDRESS_MISMATCH and no user.
//
// The notary takes an address only with a kind that names a person a door is made for, and only an address of the
// one shape Cognito is handed. It never logs, counts or returns it, and an address it could not store never undoes the
// record: the record counts, and the Door row says the gate has no address for it.

/** The kinds whose record a door address may come with: they name a person by `email_hmac`. A regenesis names its
 *  new founder (`keeper.email_hmac`), whose door is their own, never the removed founder's `wd-owner`. */
export const DOOR_KINDS: readonly string[] = Object.freeze(["keeper.invite", "people.set", "regenesis"]);

export const DOOR_PREFIX = "door/";
const SHA256_HEX = /^[0-9a-f]{64}$/;
/** The longest address Cognito is handed (src/awslite/svc/cognito.ts). */
export const DOOR_ADDRESS_MAX_CHARS = 254;
// The same shape src/awslite/svc/cognito.ts hands to Cognito: lower-case, no space, no control character.
const ADDRESS =
  /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/** The address as the notary stores it, or null when it is not one. The caller lower-cases and trims; nothing here does. */
export function doorAddress(v: unknown): string | null {
  return typeof v === "string" && v.length <= DOOR_ADDRESS_MAX_CHARS && ADDRESS.test(v) ? v : null;
}

/** `door/<record_sha256>.json`. Throws on anything but a sha256. */
export function doorKey(record_sha256: string): string {
  if (!SHA256_HEX.test(record_sha256)) throw new RangeError("a sign-in is named by a record's sha256");
  return `${DOOR_PREFIX}${record_sha256}.json`;
}

/** The record a door key names, or null for any other key. */
export function doorRecordOf(key: string): string | null {
  const m = /^door\/([0-9a-f]{64})\.json$/.exec(key);
  return m === null ? null : (m[1] as string);
}

export interface DoorFile {
  readonly v: 1;
  readonly address: string;
}

export function doorBytes(address: string): Uint8Array {
  const a = doorAddress(address);
  if (a === null) throw new RangeError("not a sign-in address");
  return new TextEncoder().encode(JSON.stringify({ v: 1, address: a } satisfies DoorFile));
}

/** A stored door file's address, or null when the bytes are not exactly one the notary writes. */
export function readDoorFile(
  bytes: Uint8Array | null,
  owner?: GenesisFacts["owner_channel"],
  open?: (token: string) => string | null,
): string | null {
  if (bytes === null || bytes.length > 1024) return null;
  if (owner === undefined) {
    try {
      const parsed = parseStrict(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
      if (!parsed.ok || !parsed.value || typeof parsed.value !== "object" || !("v" in parsed.value)) return null;
      const o = parsed.value;
      if (o.v !== 1) return null;
      if (Object.keys(o).length === 2 && "address" in o) return doorAddress(o.address);
    } catch {
      return null;
    }
  }
  const seal = readOpeningFile(bytes);
  if (!seal || !("openings" in seal)) return null;
  const first = seal.openings[0];
  if (
    owner !== undefined &&
    (!owner ||
      !first ||
      owner.channel_id !== first.channel_id ||
      channelFingerprint(first.channel_id, first.nonce, first.address) !== owner.fp)
  )
    return null;
  return doorAddress(seal.sealed_address === undefined ? seal.address : open?.(seal.sealed_address));
}

import { createHash } from "node:crypto";
import {
  channelFingerprint,
  genesisChannels,
  normaliseAddress,
  ownerChannel,
  readGenesis,
} from "../authority/kernel/genesis.js";
import { readChannelList } from "../authority/kernel/kinds/witness-channels.js";
import { type Json, parseStrict } from "../authority/kernel/strictjson.js";
import { DOOR_TOKEN } from "./door-seal.js";

// What opens a channel's fingerprint. The ledger holds an e-mail channel as `fp = channelFingerprint(channel_id, nonce,
// address)` and a staged webhook value as its sha256; never the address or the value. The console seals what it typed
// to the drafted body (the door seal, src/console/door-seal.ts), and it comes back with the signature. Both the console
// and the notary prove it against the body it came back with; the notary, once the record has landed, writes it
// write-once to `door/<record_sha256>.json` beside the doors (door-address.ts), the prefix only the notary writes and
// only the gate reads. The gate reads an opening when the record is effective: an e-mail channel's address and nonce
// for its topic subscription (src/gate/derived/subscriptions.ts), a staged value for the push step's Secret.
//
// The input is attacker-controlled. Nothing here throws on a bad input, and nothing here logs a value.

/**
 * The kinds whose record an opening may come with. Genesis opens the channel set it makes effective: the first keeper's
 * owner channel, whose id and nonce come from the setup code in its body, beside the address the launcher bound.
 */
export const OPENING_KINDS: readonly string[] = Object.freeze(["witness.channels", "secret.stage", "genesis"]);

export interface ChannelOpening {
  readonly channel_id: string;
  readonly nonce: string;
  readonly address: string;
}

/**
 * What travels sealed to a drafted body: the address and nonce of each e-mail channel the body adds, or the value a
 * stage fingerprints. Never in a body, a log or a page.
 */
export type InviteDoor = { readonly address: string } | { readonly sealed_address: string };

export type ChannelSeal =
  | {
      readonly v: 1;
      readonly openings: readonly ChannelOpening[];
      readonly address?: string;
      readonly sealed_address?: string;
    }
  | { readonly v: 1; readonly value: string };

/** The largest seal text: a 254-character address with its id and nonce, or a 512-character value, with room. */
export const SEAL_MAX_CHARS = 1024;
const NONCE = /^[0-9a-f]{32}$/;
const CHANNEL_ID = /^C-[0-9a-f]{8}$/;
const sha256 = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");

/** The seal as the bytes the door sealer carries and the notary stores. */
export function sealText(seal: ChannelSeal): string {
  return JSON.stringify(seal);
}

type Obj = Readonly<Record<string, Json>>;
const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * The seal that came back with a signed body, when it proves that body: every opening is an e-mail channel the body
 * holds, at the fingerprint its address and nonce give; a value is the one whose sha256 the stage names. Null for
 * anything else, so a seal lifted from another draft, or edited, reaches nobody.
 */
export function proveSeal(kind: string, bodyText: string, sealed: string): ChannelSeal | null {
  if (typeof sealed !== "string" || sealed.length > SEAL_MAX_CHARS || typeof bodyText !== "string") return null;
  const body = parseStrict(bodyText);
  const seal = parseStrict(sealed);
  if (!body.ok || !seal.ok || !isObj(body.value) || !isObj(seal.value)) return null;
  const b = body.value;
  const s = readSeal(seal.value);
  if (s === null) return null;
  if ("value" in s) return kind === "secret.stage" && sha256(s.value) === b.fingerprint ? s : null;
  if (kind !== "witness.channels" && kind !== "genesis") return null;
  const g = kind === "genesis" ? readGenesis(bodyText) : null;
  const channels = g === null ? readChannelList(b.channels) : g.ok ? genesisChannels(g.facts) : null;
  if (channels === null) return null;
  // Only a founding invite shares its owner's opening. The terminal relays ciphertext, never an address.
  if (g?.ok && g.facts.invite !== null) {
    const paired = isObj(b.setup) && typeof b.setup.commitment === "string";
    if ((paired ? s.sealed_address : s.address) === undefined || g.facts.owner_fp === null) return null;
    if (s.openings[0]?.channel_id !== g.facts.owner_channel?.channel_id) return null;
  } else if (s.address !== undefined || s.sealed_address !== undefined) return null;
  for (const o of s.openings) {
    const c = channels.find((x) => x.channel_id === o.channel_id);
    if (c?.kind !== "email" || channelFingerprint(o.channel_id, o.nonce, o.address) !== c.fp) return null;
  }
  return s;
}

/**
 * The opening of a genesis body's owner channel, from the address the launcher bound (the console's `founderEmail`):
 * the id and nonce the setup code in the body gives, proved against the fingerprint genesis seals. Null when the body
 * binds no owner address or the address is not the one it fingerprints, so a wrong address opens nothing.
 */
export function genesisOpening(bodyText: string, ownerAddress: unknown, invite?: InviteDoor): string | null {
  const body = typeof bodyText === "string" ? parseStrict(bodyText) : null;
  const setup = body?.ok === true && isObj(body.value) ? body.value.setup : undefined;
  const ch = isObj(setup) ? ownerChannel(setup.code) : null;
  const address = normaliseAddress(ownerAddress);
  if (ch === null || address === null) return null;
  const text = sealText({ v: 1, openings: [{ channel_id: ch.channel_id, nonce: ch.nonce, address }], ...invite });
  return proveSeal("genesis", bodyText, text) === null ? null : text;
}

/** The bytes the notary stores for a proved seal. */
export function openingBytes(seal: ChannelSeal): Uint8Array {
  return new TextEncoder().encode(sealText(seal));
}

/**
 * A stored opening's shape, or null. It proves nothing on its own: the gate proves each opening against the effective
 * channel's fingerprint (src/gate/effective.ts) and each value against the effective stage's, at use.
 */
export function readOpeningFile(bytes: Uint8Array | null): ChannelSeal | null {
  if (bytes === null || bytes.length > SEAL_MAX_CHARS * 4) return null;
  let parsed: ReturnType<typeof parseStrict>;
  try {
    parsed = parseStrict(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
  } catch {
    return null;
  }
  if (!parsed.ok || !isObj(parsed.value)) return null;
  return readSeal(parsed.value);
}

function readSeal(s: Obj): ChannelSeal | null {
  const count = Object.keys(s).length;
  if (s.v !== 1) return null;
  if (count === 2 && typeof s.value === "string") return { v: 1, value: s.value };
  if (!Array.isArray(s.openings) || s.openings.length < 1) return null;
  let invite: InviteDoor | undefined;
  if (count !== 2) {
    if (count !== 3 || s.openings.length !== 1) return null;
    if (typeof s.address === "string" && normaliseAddress(s.address) === s.address) invite = { address: s.address };
    else if (typeof s.sealed_address === "string" && DOOR_TOKEN.test(s.sealed_address))
      invite = { sealed_address: s.sealed_address };
    else return null;
  }
  const out: ChannelOpening[] = [];
  for (const o of s.openings as readonly Json[]) {
    if (!isObj(o) || Object.keys(o).length !== 3) return null;
    const { channel_id, nonce, address } = o;
    if (typeof channel_id !== "string" || !CHANNEL_ID.test(channel_id)) return null;
    if (
      typeof nonce !== "string" ||
      !NONCE.test(nonce) ||
      typeof address !== "string" ||
      normaliseAddress(address) !== address
    )
      return null;
    if (out.some((x) => x.channel_id === channel_id)) return null;
    out.push(Object.freeze({ channel_id, nonce, address }));
  }
  return { v: 1, openings: Object.freeze(out), ...invite };
}

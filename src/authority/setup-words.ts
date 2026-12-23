// New draws use v2. Word count distinguishes earlier installations before the checksum is verified.
import { SETUP_CODE, setupCommitment } from "./kernel/genesis.js";
import { sha256 } from "./kernel/intrinsics.js";
import { SEAL_WORDS } from "./kernel/seal.js";

export const SETUP_V1_BYTES = 15;
const V1_WORDS = 13;
export const SETUP_V2_BYTES = 32;
export const SETUP_CODE_BYTES = SETUP_V2_BYTES;
export const SETUP_WORD_COUNT = Math.ceil((SETUP_CODE_BYTES * 8) / 10) + 1;

/** As in the setup command, the caller supplies the random byte source. */
export function drawSetupV2(random: (size: number) => Uint8Array) {
  const bytes = random(SETUP_V2_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== SETUP_V2_BYTES)
    throw new TypeError("Expected 32 random bytes");
  const code = `v2_${base32(bytes)}`;
  return { code, words: codeWords(code), commitment: setupCommitment(code) as string };
}

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32(bytes: Uint8Array): string {
  let out = "";
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += BASE32.charAt((acc >> (bits - 5)) & 31);
      bits -= 5;
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += BASE32.charAt((acc << (5 - bits)) & 31);
  return out;
}

function unbase32(code: string): Uint8Array {
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const c of code) {
    acc = (acc << 5) | BASE32.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      out.push((acc >> (bits - 8)) & 255);
      bits -= 8;
    }
    acc &= (1 << bits) - 1;
  }
  return Uint8Array.from(out);
}

function bitsOf(bytes: Uint8Array): number[] {
  const out: number[] = [];
  for (const b of bytes) for (let i = 7; i >= 0; i -= 1) out.push((b >> i) & 1);
  return out;
}

function indexAt(bits: readonly number[], from: number): number {
  let n = 0;
  for (let i = 0; i < 10; i += 1) n = (n << 1) | (bits[from + i] ?? 0);
  return n;
}

function checksumIndex(bytes: Uint8Array): number {
  return indexAt(bitsOf(sha256(bytes)), 0);
}

/** The words a setup code is shown as. Throws for anything that is not a setup code. */
export function codeWords(code: string): readonly string[] {
  if (!SETUP_CODE.test(code)) throw new TypeError("not a setup code");
  const bytes = unbase32(code.startsWith("v2_") ? code.slice(3) : code);
  const bits = bitsOf(bytes);
  const words: string[] = [];
  for (let w = 0; w * 10 < bits.length; w += 1) words.push(SEAL_WORDS[indexAt(bits, w * 10)] ?? "");
  words.push(SEAL_WORDS[checksumIndex(bytes)] ?? "");
  return Object.freeze(words);
}

export type WordsResult =
  | { readonly ok: true; readonly code: string; readonly commitment: string }
  | { readonly ok: false; readonly why: string };

/** The setup code the words spell, checked: each on the list, the last one the checksum. */
export function codeFromWords(text: string): WordsResult {
  const words = text
    .trim()
    .toLowerCase()
    .split(/[\s,.-]+/)
    .filter((w) => w !== "");
  const v2 = words.length === SETUP_WORD_COUNT;
  if (!v2 && words.length !== V1_WORDS) {
    return {
      ok: false,
      why: `Expected ${SETUP_WORD_COUNT} words or ${V1_WORDS} words from earlier setup. You entered ${words.length}.`,
    };
  }
  const bits: number[] = [];
  for (const [i, w] of words.entries()) {
    const n = SEAL_WORDS.indexOf(w);
    if (n < 0) return { ok: false, why: `Word ${i + 1} is not one of the setup words. Check its spelling.` };
    if (i < words.length - 1) for (let b = 9; b >= 0; b -= 1) bits.push((n >> b) & 1);
  }
  const bytes = new Uint8Array(v2 ? SETUP_V2_BYTES : SETUP_V1_BYTES);
  if (bits.slice(bytes.length * 8).some(Boolean)) return { ok: false, why: "Check the word before the checksum." };
  for (let i = 0; i < bytes.length; i += 1) {
    let v = 0;
    for (let b = 0; b < 8; b += 1) v = (v << 1) | (bits[i * 8 + b] ?? 0);
    bytes[i] = v;
  }
  if (SEAL_WORDS[checksumIndex(bytes)] !== words[words.length - 1]) {
    return {
      ok: false,
      why: v2
        ? "The last word does not match the earlier words. One of the words is wrong or out of order."
        : "The last word does not match the other twelve. One of the words is wrong or out of order.",
    };
  }
  const code = (v2 ? "v2_" : "") + base32(bytes);
  return { ok: true, code, commitment: setupCommitment(code) as string };
}

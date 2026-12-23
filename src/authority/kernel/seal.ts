// The seal: six words and an 8 by 8 mirrored sigil drawn from a SHA-256.
//
// Words: the first 60 bits of the hash, as six 10-bit indices (most significant bit first) into the fixed list of
// 1,024 words in data/seal-words.txt. Sigil: the next 32 bits fill the left half of an 8 by 8 grid, row by row, four
// cells a row; the right half mirrors the left. A set bit is an Ember cell (`E`), a clear one a Bone cell (`B`).
//
// What the seal is for: two people reading their seals aloud catch a console that drafted something other than what
// each of them saw, because an honest signer computes the seal itself. What it is not: 60 bits can be ground, and
// whoever serves the page chooses what is shown. The adversarial check is the Witness notice with the full hash.
//
// The list is not a seed-phrase list: no word is in the BIP39 English list, so a seal never reads as a wallet phrase
// to a detector or a person. data/seal-words.txt is the reviewed list; data/seal-words.json is the same words in the
// form the kernel may import (the kernel reads no file at run time). A test holds the two equal and pins the hash.
//
// The signer's page script carries a port of this function; a test holds the two equal on 10,000 hashes.
//
// This file imports only sibling kernel files and kernel data.

import wordsFile from "./data/seal-words.json" with { type: "json" };

export const SEAL_WORD_COUNT = 6;
export const SEAL_LIST_SIZE = 1024;
export const SIGIL_SIZE = 8;

export interface Seal {
  /** Six words, in order. */
  readonly words: readonly string[];
  /** Eight rows of eight cells, `E` (Ember) or `B` (Bone); each row reads the same from either end. */
  readonly sigil: readonly string[];
}

const SHA256_HEX = /^[0-9a-f]{64}$/;
const WORD = /^[a-z]{3,8}$/;

function loadWords(): readonly string[] {
  const raw: unknown = wordsFile;
  if (typeof raw !== "object" || raw === null || (raw as { version?: unknown }).version !== 1) {
    throw new Error("seal-words.json: not version 1");
  }
  const words = (raw as { words?: unknown }).words;
  if (!Array.isArray(words) || words.length !== SEAL_LIST_SIZE) throw new Error("seal-words.json: not 1,024 words");
  const seen = new Set<string>();
  for (const w of words) {
    if (typeof w !== "string" || !WORD.test(w) || seen.has(w)) throw new Error("seal-words.json: a bad word");
    seen.add(w);
  }
  return Object.freeze([...(words as string[])]);
}

export const SEAL_WORDS: readonly string[] = loadWords();

function bitsOf(hex: string): number[] {
  const bits: number[] = [];
  for (const c of hex) {
    const n = Number.parseInt(c, 16);
    for (let i = 3; i >= 0; i -= 1) bits.push((n >> i) & 1);
  }
  return bits;
}

/** The seal of a SHA-256 given as 64 lowercase hex characters, or null for anything else. */
export function seal(sha256Hex: unknown): Seal | null {
  if (typeof sha256Hex !== "string" || !SHA256_HEX.test(sha256Hex)) return null;
  const bits = bitsOf(sha256Hex);
  const words: string[] = [];
  for (let w = 0; w < SEAL_WORD_COUNT; w += 1) {
    let index = 0;
    for (let i = 0; i < 10; i += 1) index = (index << 1) | (bits[w * 10 + i] ?? 0);
    words.push(SEAL_WORDS[index] ?? "");
  }
  const sigil: string[] = [];
  for (let r = 0; r < SIGIL_SIZE; r += 1) {
    const half: string[] = [];
    for (let c = 0; c < SIGIL_SIZE / 2; c += 1) half.push(bits[60 + r * 4 + c] === 1 ? "E" : "B");
    sigil.push(half.join("") + [...half].reverse().join(""));
  }
  return Object.freeze({ words: Object.freeze(words), sigil: Object.freeze(sigil) });
}

/** The seal's words as a person reads them aloud. */
export function sealText(s: Seal): string {
  return s.words.join(" ");
}

import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { claimViolations, plainViolations, remnantViolations } from "../../console/words/plain.js";
import { BIP39_ENGLISH } from "../../fieldpolicy/packs/bip39-english.js";
import { bip39 } from "../../fieldpolicy/packs/crypto.js";
import wordsFile from "./data/seal-words.json" with { type: "json" };
import { SEAL_LIST_SIZE, SEAL_WORDS, seal, sealText } from "./seal.js";

const TXT = new URL("./data/seal-words.txt", import.meta.url);
// The reviewed list, pinned: a changed word changes every seal ever read aloud, so it is a deliberate edit here too.
const TXT_SHA256 = "ccad72dcbe0422a2d9b9f8b9bb4ac01008432dec51fd0bc4b7d995d1a72ab1b9";

const hashOf = (s: string): string => createHash("sha256").update(s).digest("hex");

describe("the seal word list", () => {
  it("is the pinned text file, one word a line, and the JSON the kernel imports holds the same words", () => {
    const text = readFileSync(TXT, "utf8");
    expect(hashOf(text)).toBe(TXT_SHA256);
    const lines = text.split("\n");
    expect(lines.pop()).toBe("");
    expect(lines).toEqual(wordsFile.words);
    expect(SEAL_WORDS).toEqual(lines);
  });

  it("has 1,024 distinct words of three to eight lowercase letters, in sorted order", () => {
    expect(SEAL_WORDS).toHaveLength(SEAL_LIST_SIZE);
    expect(new Set(SEAL_WORDS).size).toBe(SEAL_LIST_SIZE);
    for (const w of SEAL_WORDS) expect(w).toMatch(/^[a-z]{3,8}$/);
    expect([...SEAL_WORDS].sort()).toEqual(SEAL_WORDS);
  });

  it("shares no word with the BIP39 English list", () => {
    const bip = new Set(BIP39_ENGLISH);
    expect(SEAL_WORDS.filter((w) => bip.has(w))).toEqual([]);
  });

  // A screen shows a draft's check words drawn from its hash, so a word the console's words gates refuse would fail a
  // page at random: every word alone and beside every other must pass them.
  it("holds no word the console's words gates refuse, alone or beside another seal word", () => {
    const refused = (t: string) =>
      [...remnantViolations(t), ...claimViolations(t), ...plainViolations(t, { keepers: 1 })].map((v) => v.word);
    expect(SEAL_WORDS.flatMap((w) => refused(w).map((r) => `${w}: ${r}`))).toEqual([]);
    const pairs: string[] = [];
    for (const a of SEAL_WORDS)
      for (const b of SEAL_WORDS) for (const r of refused(`${a} ${b}`)) pairs.push(`${a} ${b}: ${r}`);
    expect(pairs).toEqual([]);
  });

  it("holds no two words one letter apart, so a word misheard aloud is never another word", () => {
    const set = new Set(SEAL_WORDS);
    const letters = "abcdefghijklmnopqrstuvwxyz";
    for (const w of SEAL_WORDS) {
      for (let i = 0; i < w.length; i += 1) {
        for (const c of letters) {
          const swapped = w.slice(0, i) + c + w.slice(i + 1);
          if (swapped !== w) expect(set.has(swapped), `${w} / ${swapped}`).toBe(false);
        }
      }
    }
  });
});

describe("seal", () => {
  it("reads six 10-bit indices then the 32 sigil bits, most significant bit first", () => {
    const zero = seal("0".repeat(64));
    expect(zero?.words).toEqual(Array(6).fill(SEAL_WORDS[0]));
    expect(zero?.sigil).toEqual(Array(8).fill("BBBBBBBB"));
    const ones = seal("f".repeat(64));
    expect(ones?.words).toEqual(Array(6).fill(SEAL_WORDS[1023]));
    expect(ones?.sigil).toEqual(Array(8).fill("EEEEEEEE"));
    // Index 1 in the first word: bit 9 set, i.e. the tenth bit. 0x004 = 0000 0000 0100 -> bits 0..11, bit 9 is set.
    const one = seal(`004${"0".repeat(61)}`);
    expect(one?.words[0]).toBe(SEAL_WORDS[1]);
    expect(one?.words.slice(1)).toEqual(Array(5).fill(SEAL_WORDS[0]));
    // Bit 60 is the top-left cell, and its mirror the top-right: hex digit 15 (bits 60..63) = 0x8.
    const corner = seal(`${"0".repeat(15)}8${"0".repeat(48)}`);
    expect(corner?.words).toEqual(Array(6).fill(SEAL_WORDS[0]));
    expect(corner?.sigil[0]).toBe("EBBBBBBE");
    expect(corner?.sigil.slice(1)).toEqual(Array(7).fill("BBBBBBBB"));
    // Bit 91 is the last cell of the left half of the last row: hex digit 22 (bits 88..91) = 0x1.
    const last = seal(`${"0".repeat(22)}1${"0".repeat(41)}`);
    expect(last?.sigil[7]).toBe("BBBEEBBB");
    // Bits 92 and on are never read.
    expect(seal(`${"0".repeat(23)}${"f".repeat(41)}`)).toEqual(zero);
  });

  it("mirrors every row and is a pure function of the hash", () => {
    for (let i = 0; i < 200; i += 1) {
      const h = randomBytes(32).toString("hex");
      const s = seal(h);
      expect(s).not.toBeNull();
      for (const row of s?.sigil ?? []) {
        expect(row).toMatch(/^[EB]{8}$/);
        expect([...row].reverse().join("")).toBe(row);
      }
      expect(seal(h)).toEqual(s);
    }
  });

  it("refuses anything but 64 lowercase hex characters", () => {
    for (const bad of ["", "0".repeat(63), "0".repeat(65), "F".repeat(64), `g${"0".repeat(63)}`, 7, null, undefined]) {
      expect(seal(bad)).toBeNull();
    }
  });

  it("never looks like a seed phrase to the detector, alone or ten seals in a row", () => {
    const texts: string[] = [];
    for (let i = 0; i < 10_000; i += 1) {
      const s = seal(hashOf(`seal ${i}`));
      if (s === null) throw new Error("no seal");
      const text = sealText(s);
      expect(text.split(" ")).toHaveLength(6);
      expect(bip39.match(text, {})).toBeUndefined();
      texts.push(text);
    }
    for (let i = 0; i + 10 <= texts.length; i += 10) {
      expect(bip39.match(texts.slice(i, i + 10).join(" "), {})).toBeUndefined();
    }
  });
});

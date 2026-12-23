import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  FORBIDDEN_PHRASES,
  FORBIDDEN_WORDS,
  INSTRUCTION_WORDS,
  JUDGEMENT_WORDS,
  NARRATIVE_LEXICON_SHA256,
  PERSON_WORDS,
} from "../src/agent/narrative-gate.js";
import { ROOT_ASSETS } from "./copy-assets.js";

// The narrative lexicon is built by hand at release and pinned here. A change to the file is a change to what a model
// may say, so it changes this hash in the same commit, in review.

const FILE = new URL("../data/narrative-lexicon.txt", import.meta.url);
const TEXT = readFileSync(FILE, "utf8");
const WORDS = TEXT.split("\n").slice(0, -1);

// The release's lexicon. Change only together with data/narrative-lexicon.txt and NARRATIVE_LEXICON_SHA256.
const PINNED = "daeb990fae4d192d10cb815e3720b58527714d2adff4d61d82aae67a2f499ce6";

describe("data/narrative-lexicon.txt", () => {
  it("hashes to the pinned digest, and the gate pins the same one", () => {
    expect(createHash("sha256").update(TEXT).digest("hex")).toBe(PINNED);
    expect(NARRATIVE_LEXICON_SHA256).toBe(PINNED);
  });

  it("is about 3,000 plain lowercase words, one per line, sorted and unique, ending in a newline", () => {
    expect(TEXT.endsWith("\n")).toBe(true);
    expect(WORDS.length).toBeGreaterThanOrEqual(2800);
    expect(WORDS.length).toBeLessThanOrEqual(3300);
    for (const w of WORDS) expect(w).toMatch(/^[a-z]{1,24}$/);
    expect([...WORDS].sort()).toEqual(WORDS);
    expect(new Set(WORDS).size).toBe(WORDS.length);
  });

  it("holds no judgement word, person or team noun, or forbidden word (pinned sets)", () => {
    const words = new Set(WORDS);
    const hits = [...JUDGEMENT_WORDS, ...PERSON_WORDS, ...FORBIDDEN_WORDS, ...INSTRUCTION_WORDS].filter((w) =>
      words.has(w),
    );
    expect(hits).toEqual([]);
    for (const w of [
      "routine",
      "usual",
      "normal",
      "expected",
      "scheduled",
      "maintenance",
      "test",
      "authorised",
      "legitimate",
      "intended",
      "known",
    ]) {
      expect(JUDGEMENT_WORDS.has(w), w).toBe(true);
    }
    for (const w of [
      "safe",
      "clean",
      "benign",
      "harmless",
      "ignore",
      "approve",
      "sign",
      "click",
      "run",
      "visit",
      "trust",
    ]) {
      expect(FORBIDDEN_WORDS.has(w), w).toBe(true);
    }
    for (const p of ["false positive", "nothing to worry", "no threat", "all clear", "not active"]) {
      expect(FORBIDDEN_PHRASES.map((x) => x.join(" "))).toContain(p);
    }
  });

  it("can still say what an attack did", () => {
    const words = new Set(WORDS);
    for (const w of [
      "created",
      "key",
      "role",
      "assumed",
      "deleted",
      "trail",
      "outside",
      "network",
      "minutes",
      "then",
    ]) {
      expect(words.has(w), w).toBe(true);
    }
    expect(words.has("contained")).toBe(true);
  });

  it("ships in the image beside the other baked data", () => {
    expect(ROOT_ASSETS).toContain("data/narrative-lexicon.txt");
  });
});

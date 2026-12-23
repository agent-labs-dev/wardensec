import type { Detector } from "../detectors.js";
import { BIP39_ENGLISH } from "./bip39-english.js";

// The opt-in `crypto` detector pack (detectors.packs): raw private keys, EVM addresses and BIP39 phrases.

const HEX64 = /(?<![0-9A-Fa-f])(?<!sha256:)(?:0x)?[0-9A-Fa-f]{64}(?![0-9A-Fa-f])/;

// Normalised so the same key fingerprints equally with or without 0x and in either case.
export const hex64: Detector = {
  id: "hex64",
  pack: "crypto",
  // A raw private key.
  kind: "credential",
  hashScope: "match",
  match(value: string): string | undefined {
    const m = HEX64.exec(value);
    return m === null ? undefined : m[0].replace(/^0x/, "").toLowerCase();
  },
};

const EVM = /(?<![0-9A-Za-z])0x[0-9A-Fa-f]{40}(?![0-9A-Fa-f])/;

export const evmAddress: Detector = {
  id: "evm_address",
  pack: "crypto",
  // An address is a public identifier, like an email: it classifies a value, it is never reportable.
  kind: "benign",
  hashScope: "match",
  match(value: string): string | undefined {
    const m = EVM.exec(value);
    return m === null ? undefined : m[0].toLowerCase();
  },
};

export const BIP39_MIN_WORDS = 12;
let wordSet: ReadonlySet<string> | undefined;

function isBip39Word(w: string): boolean {
  wordSet ??= new Set(BIP39_ENGLISH);
  return wordSet.has(w);
}

// A run of >= 12 consecutive wordlist words (12/15/18/21/24-word phrases), joined by single spaces.
export const bip39: Detector = {
  id: "bip39",
  pack: "crypto",
  // A seed phrase.
  kind: "credential",
  hashScope: "match",
  match(value: string): string | undefined {
    const words = value.toLowerCase().split(/[^a-z]+/);
    let run: string[] = [];
    for (const w of words) {
      if (w.length >= 3 && isBip39Word(w)) {
        run.push(w);
        continue;
      }
      if (run.length >= BIP39_MIN_WORDS) return run.join(" ");
      run = [];
    }
    return run.length >= BIP39_MIN_WORDS ? run.join(" ") : undefined;
  },
};

export const CRYPTO_DETECTORS: readonly Detector[] = [hex64, evmAddress, bip39];

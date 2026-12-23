import { ROOT_1_TEXT } from "./data/root-1.js";

// The root built into this code. src/release/data/root-1.ts is generated from data/root-1.txt by
// tools/release/root-module.ts (wiring audit 2, E2), so dist/, setup-dist/, the trust-path zips and every bundle carry
// it as code with no copy step; src/release/builtin-root.test.ts holds the module byte-equal to the text file and reads
// it back from a compiled dist/ and from the gate's zip. Never null; the type stays what callers verify against.

let cached: Uint8Array | undefined;

export function builtInRootBytes(): Uint8Array | null {
  cached ??= new Uint8Array(Buffer.from(ROOT_1_TEXT, "latin1"));
  return cached;
}

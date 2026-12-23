// Quarantine of untrusted strings (`untrusted`, injection isolation). Every string a schema does not mark trusted
// passes through here before it is admitted to the side table; the model never sees the result, the renderer sees it
// only through a handle.

import type { Tainted } from "../quarantine/types.js";

export const UNTRUSTED_MAX_CHARS = 128;

// Cc (controls), Cf (zero-width, bidi overrides/isolates, soft hyphen, BOM, tag characters), Zl/Zp line and paragraph
// separators, interlinear annotation anchors.
const STRIP = /[\p{Cc}\p{Cf}\u2028\u2029\uFFF9-\uFFFB]/gu;
const BLANK = /[\t\n\r\v\f]/g;

// NFKC → whitespace controls to a space → strip → trim → at most 128 code points (never a split surrogate). The only
// producer of `Tainted`: tools/no-taint-casts.test.ts refuses a cast to it anywhere else.
export function quarantineString(raw: string): Tainted {
  const normalised = raw.normalize("NFKC").replace(BLANK, " ").replace(STRIP, "").replace(/ {2,}/g, " ").trim();
  const points = Array.from(normalised);
  return (points.length <= UNTRUSTED_MAX_CHARS ? normalised : points.slice(0, UNTRUSTED_MAX_CHARS).join("")) as Tainted;
}

// True when quarantine would alter the string: a probe for fixtures and for "was this name carrying hidden characters"
// colour (never a severity input, I5).
export function carriesHiddenCharacters(raw: string): boolean {
  return new RegExp(STRIP.source, "u").test(raw) || raw.normalize("NFKC") !== raw;
}

// Environment-variable / key names that look like they hold a credential. A static shape over the name only; the value
// goes to the field-policy detectors, never here.
const CREDENTIAL_NAME =
  /(secret|token|passw(or)?d|pwd|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth|bearer|mnemonic|seed[_-]?phrase|signing[_-]?key)/i;

export type NameShape = "credential" | "plain";

export function nameShape(name: string): NameShape {
  return CREDENTIAL_NAME.test(name) ? "credential" : "plain";
}

// Untrusted strings in logs. An estate string that must be logged (a service error code, a proxy host, a
// refused resource token) is wrapped by untrusted(). The wrapper never holds the text. The independent bundles hold no
// fingerprint key, so their fence refuses an Untrusted value.

import { createHmac, randomBytes } from "node:crypto";

declare const UNTRUSTED: unique symbol;

// Made only by untrusted. A cast to it is refused by tools/no-taint-casts.test.ts.
export interface Untrusted {
  readonly [UNTRUSTED]: true;
}

export const UNTRUSTED_CLASSES = Object.freeze(["ascii", "unicode", "control", "bidi", "oversize"] as const);
export type UntrustedClass = (typeof UNTRUSTED_CLASSES)[number];

// What an Untrusted value is written as, everywhere.
export interface UntrustedOut {
  readonly h: string;
  readonly len: number;
  readonly class: UntrustedClass;
}

// The hash input is this prefix and then the string, so an observability hash never equals a finding fingerprint
// made with the same key.
export const UNTRUSTED_DOMAIN = "obs.v1\0";
export const UNTRUSTED_HASH_HEX = 16;
export const UNTRUSTED_KEY_MIN_BYTES = 32;

// Longer than any name an estate legitimately carries in one field (a DNS name is at most 253; an IAM name 128).
export const UNTRUSTED_OVERSIZE = 256;

// Bidi embeddings, overrides, isolates and marks: they reorder what a reader sees.
const BIDI = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/u;
// controls, format characters (zero-width, soft hyphen, tag characters), lone surrogates, line and paragraph
// separators, interlinear annotation anchors.
const CONTROL = /[\p{Cc}\p{Cf}\p{Cs}\u2028\u2029\uFFF9-\uFFFB]/u;
const NON_ASCII = /[\u0080-\u{10FFFF}]/u;

// The process key. Until the scanner installs the fingerprint key, a random key stands in: a line written before the
// key is loaded is still unreadable, it only cannot be matched across processes.
let processKey: Uint8Array = randomBytes(UNTRUSTED_KEY_MIN_BYTES);

// Install the fingerprint key (copied). Every Untrusted made afterwards hashes under it.
export function setUntrustedKey(key: Uint8Array): void {
  if (!(key instanceof Uint8Array) || key.byteLength < UNTRUSTED_KEY_MIN_BYTES) {
    throw new RangeError(`the untrusted-field key must be at least ${UNTRUSTED_KEY_MIN_BYTES} bytes`);
  }
  processKey = Uint8Array.from(key);
}

// The `h` of a string under a key. The console uses it to resolve a logged hash against a name from evidence.
export function untrustedDigest(key: Uint8Array, s: string): string {
  return createHmac("sha256", key)
    .update(UNTRUSTED_DOMAIN, "utf8")
    .update(s, "utf8")
    .digest("hex")
    .slice(0, UNTRUSTED_HASH_HEX);
}

function codePoints(s: string): number {
  let n = 0;
  for (const _ of s) n += 1;
  return n;
}

// One class per string, the most telling first: bidi, then control, then oversize, then unicode, then ascii.
export function untrustedClass(s: string, len = codePoints(s)): UntrustedClass {
  if (BIDI.test(s)) return "bidi";
  if (CONTROL.test(s)) return "control";
  if (len > UNTRUSTED_OVERSIZE) return "oversize";
  return NON_ASCII.test(s) ? "unicode" : "ascii";
}

const MADE = new WeakMap<object, UntrustedOut>();

const OPAQUE = "[untrusted]";

// The prototype every Untrusted shares. It has no own state; the description sits in MADE, keyed by the instance.
const PROTO = Object.freeze(
  Object.create(Object.prototype, {
    toJSON: {
      value(this: object): UntrustedOut | null {
        return MADE.get(this) ?? null;
      },
    },
    toString: {
      value(): string {
        return OPAQUE;
      },
    },
    [Symbol.toPrimitive]: {
      value(): string {
        return OPAQUE;
      },
    },
  }) as object,
);

// Wrap an estate string for a log field.
export function untrusted(s: string): Untrusted {
  const text = typeof s === "string" ? s : "";
  const len = codePoints(text);
  const out: UntrustedOut = Object.freeze({
    h: untrustedDigest(processKey, text),
    len,
    class: untrustedClass(text, len),
  });
  const value = Object.freeze(Object.create(PROTO) as object);
  MADE.set(value, out);
  return value as Untrusted;
}

export function isUntrusted(value: unknown): value is Untrusted {
  return typeof value === "object" && value !== null && MADE.has(value);
}

// The written form of a value untrusted() made, or undefined for anything else (a look-alike object included).
export function untrustedOut(value: unknown): UntrustedOut | undefined {
  return typeof value === "object" && value !== null ? MADE.get(value) : undefined;
}

// The pods' fence hook (src/obs/log.ts): an Untrusted value becomes a fresh copy of its written form.
export function admitUntrusted(value: object): UntrustedOut | undefined {
  const out = MADE.get(value);
  return out === undefined ? undefined : { h: out.h, len: out.len, class: out.class };
}

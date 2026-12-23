// The DER walker and the X.509 reader the attestation classifier stands on.
//
// A keeper's hardware key may prove its model with a certificate chain, for the opt-in `attested_hardware` class; any
// passkey enrols without one. Those certificates arrive inside the record, so every byte is attacker-controlled. This file reads them itself, under fixed limits, rather than trusting a general
// parser with them:
//
//   - DER only: definite lengths, each in its shortest form; single-byte tags; universal types constructed exactly
//     when they must be (SEQUENCE and SET); and nothing after the outermost element.
//   - Depth at most 8, counted from the certificate down, through the DER held inside extension values and keys.
//   - At most 4 KiB per certificate, checked before anything is read.
//   - The primitive types a certificate uses are checked as they are met: BOOLEAN is one byte, 00 or FF; INTEGER is
//     minimal; NULL is empty; an OBJECT IDENTIFIER is well formed; a BIT STRING names 0 to 7 unused bits.
//
// Object identifiers are compared as their DER content bytes, written here in hex. Nothing turns them into numbers,
// so a long arc cannot overflow anything.
//
// Nothing here throws for any input, and no result carries input text except the attribute values a caller asks for
// by name (the leaf's OU), which the caller compares and drops.
//
// This file imports only sibling kernel files, and decodes text through intrinsics.ts.

import { civilUtcMs } from "./clock.js";
import { utf8Strict } from "./intrinsics.js";

export const MAX_DER_DEPTH = 8;
export const MAX_CERTIFICATE_BYTES = 4096;

// The largest length the walker reads. A certificate is at most 4 KiB, so two length bytes are always enough.
const MAX_LENGTH_BYTES = 2;

export const TAG = Object.freeze({
  BOOLEAN: 0x01,
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  NULL: 0x05,
  OID: 0x06,
  UTF8_STRING: 0x0c,
  PRINTABLE_STRING: 0x13,
  UTC_TIME: 0x17,
  GENERALIZED_TIME: 0x18,
  SEQUENCE: 0x30,
  SET: 0x31,
});

// One element. `start` is the offset of its tag in `source`, `body` the offset of its content, `end` the offset
// after it. `depth` is 1 for the outermost element of a certificate. `children` is set exactly when the element is
// constructed.
export interface DerElement {
  readonly tag: number;
  readonly source: Uint8Array;
  readonly start: number;
  readonly body: number;
  readonly end: number;
  readonly depth: number;
  readonly children: readonly DerElement[] | null;
}

// The content of an element, without its tag and length.
export function contentOf(el: DerElement): Uint8Array {
  return el.source.subarray(el.body, el.end);
}

// The whole element: tag, length and content.
export function bytesOf(el: DerElement): Uint8Array {
  return el.source.subarray(el.start, el.end);
}

// ---------------------------------------------------------------------------------------------------------------
// The walker.

function primitiveIsDer(tag: number, content: Uint8Array): boolean {
  const n = content.length;
  switch (tag) {
    case TAG.BOOLEAN:
      return n === 1 && (content[0] === 0x00 || content[0] === 0xff);
    case TAG.INTEGER: {
      if (n === 0) return false;
      if (n === 1) return true;
      const a = content[0] ?? 0;
      const b = content[1] ?? 0;
      // Nine leading bits all zero or all one means a shorter encoding exists.
      return !((a === 0x00 && (b & 0x80) === 0) || (a === 0xff && (b & 0x80) !== 0));
    }
    case TAG.NULL:
      return n === 0;
    case TAG.OID: {
      if (n === 0 || ((content[n - 1] ?? 0) & 0x80) !== 0) return false;
      // Each arc is base 128; a leading 0x80 would be a needless zero digit.
      let arcStart = true;
      for (const byte of content) {
        if (arcStart && byte === 0x80) return false;
        arcStart = (byte & 0x80) === 0;
      }
      return true;
    }
    case TAG.BIT_STRING: {
      if (n === 0) return false;
      const unused = content[0] ?? 0;
      if (unused > 7 || (n === 1 && unused !== 0)) return false;
      // DER sets the unused bits to zero.
      return unused === 0 || ((content[n - 1] ?? 0) & ((1 << unused) - 1)) === 0;
    }
    default:
      return true;
  }
}

interface Step {
  readonly el: DerElement;
  readonly next: number;
}

function readElement(src: Uint8Array, at: number, limit: number, depth: number): Step | null {
  if (depth > MAX_DER_DEPTH || at + 2 > limit) return null;
  const tag = src[at] ?? 0;
  // High tag numbers (low five bits all set) take more identifier bytes. X.509 never uses them.
  if ((tag & 0x1f) === 0x1f) return null;
  const constructed = (tag & 0x20) !== 0;
  if ((tag & 0xc0) === 0) {
    const number = tag & 0x1f;
    // Universal class: tag 0 is BER's end-of-contents; only SEQUENCE (16) and SET (17) are constructed in DER.
    if (number === 0) return null;
    if (constructed !== (number === 16 || number === 17)) return null;
  }
  const first = src[at + 1] ?? 0;
  let length: number;
  let header: number;
  if (first < 0x80) {
    length = first;
    header = 2;
  } else {
    const count = first & 0x7f;
    // 0x80 alone is an indefinite length; DER has none.
    if (count === 0 || count > MAX_LENGTH_BYTES || at + 2 + count > limit) return null;
    if ((src[at + 2] ?? 0) === 0) return null;
    length = 0;
    for (let i = 0; i < count; i += 1) length = length * 256 + (src[at + 2 + i] ?? 0);
    if (length < 0x80) return null;
    header = 2 + count;
  }
  const body = at + header;
  const end = body + length;
  if (end > limit) return null;
  let children: DerElement[] | null = null;
  if (constructed) {
    children = [];
    let p = body;
    while (p < end) {
      const step = readElement(src, p, end, depth + 1);
      if (step === null) return null;
      children.push(step.el);
      p = step.next;
    }
  } else if ((tag & 0xc0) === 0 && !primitiveIsDer(tag, src.subarray(body, end))) {
    return null;
  }
  const el: DerElement = Object.freeze({
    tag,
    source: src,
    start: at,
    body,
    end,
    depth,
    children: children === null ? null : Object.freeze(children),
  });
  return { el, next: end };
}

// Reads exactly one DER element that spans all of `bytes`, at most `maxBytes` long. `outerDepth` is the depth of
// the element whose content these bytes are (0 for a certificate), so depth counts on through encapsulated DER.
export function parseDer(bytes: Uint8Array, maxBytes: number, outerDepth = 0): DerElement | null {
  if (!(bytes instanceof Uint8Array) || bytes.length > maxBytes || bytes.length === 0) return null;
  const step = readElement(bytes, 0, bytes.length, outerDepth + 1);
  if (step === null || step.next !== bytes.length) return null;
  return step.el;
}

// The DER held inside an OCTET STRING, or inside a BIT STRING with no unused bits, read one level deeper.
export function encapsulated(el: DerElement): DerElement | null {
  let content = contentOf(el);
  if (el.tag === TAG.BIT_STRING) {
    if (content[0] !== 0) return null;
    content = content.subarray(1);
  } else if (el.tag !== TAG.OCTET_STRING) {
    return null;
  }
  return parseDer(content, content.length, el.depth);
}

// ---------------------------------------------------------------------------------------------------------------
// Reading primitives. Each returns null when the element is not of the type asked for.

function hexOf(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += (b < 16 ? "0" : "") + b.toString(16);
  return out;
}

// An OBJECT IDENTIFIER as the hex of its content bytes: 1.2.840.10045.2.1 is "2a8648ce3d0201".
export function oidHex(el: DerElement | undefined): string | null {
  return el !== undefined && el.tag === TAG.OID ? hexOf(contentOf(el)) : null;
}

export function readBoolean(el: DerElement | undefined): boolean | null {
  return el !== undefined && el.tag === TAG.BOOLEAN ? contentOf(el)[0] === 0xff : null;
}

// A non-negative INTEGER of at most four bytes of value, as a number.
export function readSmallUint(el: DerElement | undefined): number | null {
  if (el === undefined || el.tag !== TAG.INTEGER) return null;
  const c = contentOf(el);
  if (((c[0] ?? 0) & 0x80) !== 0) return null;
  const value = c[0] === 0 && c.length > 1 ? c.subarray(1) : c;
  if (value.length > 4) return null;
  let n = 0;
  for (const b of value) n = n * 256 + b;
  return n;
}

// The bits of a BIT STRING with no unused bits: a key or a signature.
export function readBitStringBytes(el: DerElement | undefined): Uint8Array | null {
  if (el === undefined || el.tag !== TAG.BIT_STRING) return null;
  const c = contentOf(el);
  return c[0] === 0 ? c.subarray(1) : null;
}

function digits(text: string, from: number, count: number): number | null {
  let n = 0;
  for (let i = from; i < from + count; i += 1) {
    const d = text.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return null;
    n = n * 10 + d;
  }
  return n;
}

// UTCTime "YYMMDDHHMMSSZ" (years 50 to 99 are 19xx) or GeneralizedTime "YYYYMMDDHHMMSSZ", as epoch milliseconds.
// Seconds and the Z are required; fractions and offsets are refused, as RFC 5280 asks.
export function readTime(el: DerElement | undefined): number | null {
  if (el === undefined || (el.tag !== TAG.UTC_TIME && el.tag !== TAG.GENERALIZED_TIME)) return null;
  const c = contentOf(el);
  let text = "";
  for (const b of c) text += String.fromCharCode(b);
  const yearDigits = el.tag === TAG.UTC_TIME ? 2 : 4;
  if (text.length !== yearDigits + 11 || text.charCodeAt(text.length - 1) !== 0x5a) return null;
  let year = digits(text, 0, yearDigits);
  const month = digits(text, yearDigits, 2);
  const day = digits(text, yearDigits + 2, 2);
  const hour = digits(text, yearDigits + 4, 2);
  const minute = digits(text, yearDigits + 6, 2);
  const second = digits(text, yearDigits + 8, 2);
  if (year === null || month === null || day === null || hour === null || minute === null || second === null) {
    return null;
  }
  if (yearDigits === 2) year += year >= 50 ? 1900 : 2000;
  // No certificate here is older than UTCTime's first year.
  if (year < 1950) return null;
  // The kernel's own calendar: a day the month does not have (31 April, 29 February in 2025) is refused, not rolled
  // over, and no Date global, which other code could replace, decides a certificate's validity.
  return civilUtcMs(year, month, day, hour, minute, second);
}

// ---------------------------------------------------------------------------------------------------------------
// X.509.

// Object identifiers this file reads, as content hex.
export const OID = Object.freeze({
  basicConstraints: "551d13", // 2.5.29.19
  keyUsage: "551d0f", // 2.5.29.15
  organizationalUnit: "55040b", // 2.5.4.11
  fidoAaguid: "2b0601040182e51c010104", // 1.3.6.1.4.1.45724.1.1.4
  ecPublicKey: "2a8648ce3d0201", // 1.2.840.10045.2.1
  p256: "2a8648ce3d030107", // 1.2.840.10045.3.1.7
  p384: "2b81040022", // 1.3.132.0.34
  p521: "2b81040023", // 1.3.132.0.35
  rsaEncryption: "2a864886f70d010101", // 1.2.840.113549.1.1.1
  ed25519: "2b6570", // 1.3.101.112
});

export interface Extension {
  readonly oid: string;
  readonly critical: boolean;
  // The OCTET STRING that holds the extension's own DER.
  readonly value: DerElement;
}

export type PublicKeyInfo =
  | { readonly kind: "ec"; readonly curve: "P-256" | "P-384" | "P-521" }
  | { readonly kind: "rsa"; readonly bits: number }
  | { readonly kind: "ed25519" }
  | { readonly kind: "unknown" };

export interface Certificate {
  // The whole certificate, and the signed part of it.
  readonly der: Uint8Array;
  readonly tbs: Uint8Array;
  // 1, 2 or 3.
  readonly version: number;
  // The signature AlgorithmIdentifier as DER. The copy inside the signed part is required to be the same bytes.
  readonly signature_algorithm: Uint8Array;
  readonly signature: Uint8Array;
  // Names as their DER, compared byte for byte.
  readonly issuer: Uint8Array;
  readonly subject: Uint8Array;
  readonly subject_name: DerElement;
  readonly not_before_ms: number;
  readonly not_after_ms: number;
  // SubjectPublicKeyInfo as DER, and what kind of key it holds.
  readonly spki: Uint8Array;
  readonly key: PublicKeyInfo;
  readonly extensions: readonly Extension[];
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

const EC_CURVES: ReadonlyMap<string, { readonly curve: "P-256" | "P-384" | "P-521"; readonly point: number }> = new Map(
  [
    [OID.p256, { curve: "P-256", point: 65 }],
    [OID.p384, { curve: "P-384", point: 97 }],
    [OID.p521, { curve: "P-521", point: 133 }],
  ],
);

// What a SubjectPublicKeyInfo holds. EC points must be uncompressed and of the curve's size; an RSA key's size is
// the bit length of its modulus. Anything else, or anything malformed, is "unknown", which no check accepts.
function keyInfo(spki: DerElement): PublicKeyInfo {
  const unknown: PublicKeyInfo = { kind: "unknown" };
  const [algorithm, bits] = spki.children ?? [];
  if (spki.children?.length !== 2 || algorithm?.tag !== TAG.SEQUENCE) return unknown;
  const key = readBitStringBytes(bits);
  const params = algorithm.children ?? [];
  if (key === null) return unknown;
  const id = oidHex(params[0]);
  if (id === OID.ed25519) {
    return params.length === 1 && key.length === 32 ? { kind: "ed25519" } : unknown;
  }
  if (id === OID.ecPublicKey) {
    const curve = params.length === 2 ? EC_CURVES.get(oidHex(params[1]) ?? "") : undefined;
    if (curve === undefined || key.length !== curve.point || key[0] !== 0x04) return unknown;
    return { kind: "ec", curve: curve.curve };
  }
  if (id === OID.rsaEncryption) {
    if (params.length !== 2 || params[1]?.tag !== TAG.NULL || bits === undefined) return unknown;
    const rsa = encapsulated(bits);
    const [modulus, exponent] = rsa?.children ?? [];
    if (rsa?.tag !== TAG.SEQUENCE || rsa.children?.length !== 2 || modulus?.tag !== TAG.INTEGER) return unknown;
    if (exponent?.tag !== TAG.INTEGER) return unknown;
    const n = contentOf(modulus);
    if (((n[0] ?? 0) & 0x80) !== 0) return unknown;
    const value = n[0] === 0 ? n.subarray(1) : n;
    const top = value[0] ?? 0;
    if (top === 0) return unknown;
    return { kind: "rsa", bits: value.length * 8 - (Math.clz32(top) - 24) };
  }
  return unknown;
}

function readExtensions(wrapper: DerElement | undefined): readonly Extension[] | null {
  // [3] EXPLICIT SEQUENCE SIZE (1..MAX) OF Extension.
  const list = wrapper?.children?.[0];
  if (wrapper?.children?.length !== 1 || list?.tag !== TAG.SEQUENCE) return null;
  const items = list.children ?? [];
  if (items.length === 0) return null;
  const seen = new Set<string>();
  const out: Extension[] = [];
  for (const item of items) {
    const parts = item.children ?? [];
    if (item.tag !== TAG.SEQUENCE || parts.length < 2 || parts.length > 3) return null;
    const oid = oidHex(parts[0]);
    // A certificate names each extension at most once (RFC 5280 4.2).
    if (oid === null || seen.has(oid)) return null;
    seen.add(oid);
    let critical = false;
    if (parts.length === 3) {
      const flag = readBoolean(parts[1]);
      if (flag === null) return null;
      critical = flag;
    }
    const value = parts[parts.length - 1];
    if (value === undefined || value.tag !== TAG.OCTET_STRING) return null;
    out.push(Object.freeze({ oid, critical, value }));
  }
  return Object.freeze(out);
}

function isName(el: DerElement | undefined): el is DerElement {
  if (el?.tag !== TAG.SEQUENCE) return false;
  for (const rdn of el.children ?? []) {
    if (rdn.tag !== TAG.SET || (rdn.children ?? []).length === 0) return false;
    for (const atv of rdn.children ?? []) {
      if (atv.tag !== TAG.SEQUENCE || atv.children?.length !== 2 || oidHex(atv.children[0]) === null) return false;
    }
  }
  return true;
}

// Reads a certificate: Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }, with
// TBSCertificate ::= SEQUENCE { [0] version, serial, signature, issuer, validity, subject, subjectPublicKeyInfo,
// [3] extensions }. Unique identifiers ([1], [2]) are refused; extensions only in version 3; the inner and outer
// algorithm identifiers must be the same bytes. Returns null for anything else.
export function readCertificate(der: Uint8Array): Certificate | null {
  const cert = parseDer(der, MAX_CERTIFICATE_BYTES);
  if (cert === null || cert.tag !== TAG.SEQUENCE || cert.children?.length !== 3) return null;
  const [tbs, outerAlg, sigBits] = cert.children;
  if (tbs?.tag !== TAG.SEQUENCE || outerAlg?.tag !== TAG.SEQUENCE) return null;
  const signature = readBitStringBytes(sigBits);
  if (signature === null) return null;

  const fields = tbs.children ?? [];
  let i = 0;
  let version = 1;
  if (fields[0]?.tag === 0xa0) {
    const v = fields[0].children?.length === 1 ? readSmallUint(fields[0].children[0]) : null;
    if (v === null || v > 2) return null;
    version = v + 1;
    i = 1;
  }
  const [serial, innerAlg, issuer, validity, subject, spki] = fields.slice(i, i + 6);
  if (serial?.tag !== TAG.INTEGER || innerAlg?.tag !== TAG.SEQUENCE) return null;
  if (!bytesEqual(bytesOf(innerAlg), bytesOf(outerAlg))) return null;
  if (!isName(issuer) || !isName(subject) || validity?.tag !== TAG.SEQUENCE || spki?.tag !== TAG.SEQUENCE) return null;
  if (validity.children?.length !== 2) return null;
  const notBefore = readTime(validity.children[0]);
  const notAfter = readTime(validity.children[1]);
  if (notBefore === null || notAfter === null) return null;

  const tail = fields.slice(i + 6);
  let extensions: readonly Extension[] = Object.freeze([]);
  if (tail.length > 0) {
    if (tail.length !== 1 || tail[0]?.tag !== 0xa3 || version !== 3) return null;
    const read = readExtensions(tail[0]);
    if (read === null) return null;
    extensions = read;
  }

  return Object.freeze({
    der: bytesOf(cert),
    tbs: bytesOf(tbs),
    version,
    signature_algorithm: bytesOf(outerAlg),
    signature,
    issuer: bytesOf(issuer),
    subject: bytesOf(subject),
    subject_name: subject,
    not_before_ms: notBefore,
    not_after_ms: notAfter,
    spki: bytesOf(spki),
    key: Object.freeze(keyInfo(spki)),
    extensions,
  });
}

export function findExtension(cert: Certificate, oid: string): Extension | undefined {
  return cert.extensions.find((e) => e.oid === oid);
}

// BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER (0..MAX) OPTIONAL }.
// "absent" when the certificate has none; null when it is malformed.
export function basicConstraints(
  cert: Certificate,
): { readonly ca: boolean; readonly path_len: number | null } | "absent" | null {
  const ext = findExtension(cert, OID.basicConstraints);
  if (ext === undefined) return "absent";
  const seq = encapsulated(ext.value);
  if (seq?.tag !== TAG.SEQUENCE) return null;
  const parts = seq.children ?? [];
  let at = 0;
  let ca = false;
  if (parts[0]?.tag === TAG.BOOLEAN) {
    ca = readBoolean(parts[0]) === true;
    at = 1;
  }
  let pathLen: number | null = null;
  if (at < parts.length) {
    pathLen = readSmallUint(parts[at]);
    if (pathLen === null) return null;
    at += 1;
  }
  if (at !== parts.length) return null;
  return Object.freeze({ ca, path_len: pathLen });
}

// KeyUsage ::= BIT STRING. keyCertSign is bit 5, counted from the first bit. "absent" when the certificate has
// none; null when it is malformed.
export function keyCertSign(cert: Certificate): boolean | "absent" | null {
  const ext = findExtension(cert, OID.keyUsage);
  if (ext === undefined) return "absent";
  const bits = encapsulated(ext.value);
  if (bits?.tag !== TAG.BIT_STRING) return null;
  const c = contentOf(bits);
  if (c.length < 2) return false;
  return ((c[1] ?? 0) & 0x04) !== 0;
}

// The AAGUID a FIDO attestation certificate carries: an OCTET STRING of 16 bytes inside the extension's value.
// "absent" when the certificate has none; null when it is malformed or marked critical (the FIDO specification
// says it must not be).
export function aaguidExtension(cert: Certificate): Uint8Array | "absent" | null {
  const ext = findExtension(cert, OID.fidoAaguid);
  if (ext === undefined) return "absent";
  if (ext.critical) return null;
  const inner = encapsulated(ext.value);
  if (inner?.tag !== TAG.OCTET_STRING) return null;
  const value = contentOf(inner);
  return value.length === 16 ? value : null;
}

// The values of every attribute of one type in a name, as text. Null when a value is not a UTF8String or a
// PrintableString, or is not well-formed UTF-8.
export function nameAttributes(name: DerElement, oid: string): readonly string[] | null {
  const out: string[] = [];
  for (const rdn of name.children ?? []) {
    for (const atv of rdn.children ?? []) {
      if (oidHex(atv.children?.[0]) !== oid) continue;
      const value = atv.children?.[1];
      if (value === undefined || (value.tag !== TAG.UTF8_STRING && value.tag !== TAG.PRINTABLE_STRING)) return null;
      try {
        out.push(utf8Strict(contentOf(value)));
      } catch {
        return null;
      }
    }
  }
  return Object.freeze(out);
}

import { createPublicKey, verify, X509Certificate } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { property } from "../../testing/rng.js";
import {
  aaguidExtension,
  basicConstraints,
  type Certificate,
  encapsulated,
  keyCertSign,
  MAX_CERTIFICATE_BYTES,
  MAX_DER_DEPTH,
  nameAttributes,
  OID,
  oidHex,
  parseDer,
  readBoolean,
  readCertificate,
  readSmallUint,
  readTime,
  TAG,
} from "./der.js";

// The DER walker and the X.509 reader (step 4).
//
// Attestation certificates arrive inside records, so every byte is attacker-controlled. The kernel reads them with
// its own walker under fixed limits: definite and shortest lengths, depth at most 8, at most 4 KiB per certificate,
// and the DER rules for the primitive types a certificate uses. The fixtures come from tools/gen-attest-fixtures.sh
// (the system openssl); node's own X509Certificate is the oracle for what each one says.

const FIXTURES = fileURLToPath(new URL("./__fixtures__/attest/", import.meta.url));

function pemDer(name: string): Buffer {
  const text = readFileSync(join(FIXTURES, name), "utf8");
  const body = text.replace(/-----(BEGIN|END) CERTIFICATE-----/g, "").replace(/\s+/g, "");
  return Buffer.from(body, "base64");
}

const CERT_FILES = readdirSync(FIXTURES)
  .filter((f) => f.endsWith(".pem") && !f.endsWith(".key.pem"))
  .sort();

function cert(name: string): Certificate {
  const c = readCertificate(pemDer(`${name}.pem`));
  if (c === null) throw new Error(`${name} did not read`);
  return c;
}

// A tiny DER writer for hand-built inputs.
function len(n: number): number[] {
  if (n < 0x80) return [n];
  if (n < 0x100) return [0x81, n];
  return [0x82, n >> 8, n & 0xff];
}
function tlv(tag: number, ...content: (number[] | Uint8Array)[]): number[] {
  const body = content.flatMap((c) => [...c]);
  return [tag, ...len(body.length), ...body];
}
const u8 = (bytes: number[]) => Uint8Array.from(bytes);
const ascii = (s: string) => [...s].map((c) => c.charCodeAt(0));

describe("the walker reads exactly one DER element", () => {
  it("reads a sequence and its children, with offsets and depth", () => {
    const el = parseDer(u8(tlv(0x30, tlv(0x02, [5]), tlv(0x04, [1, 2]))), 100);
    expect(el?.tag).toBe(0x30);
    expect(el?.depth).toBe(1);
    expect(el?.children?.map((c) => [c.tag, c.depth, c.body, c.end])).toEqual([
      [0x02, 2, 4, 5],
      [0x04, 2, 7, 9],
    ]);
    expect(readSmallUint(el?.children?.[0])).toBe(5);
  });

  it("reads long-form lengths in their shortest spelling", () => {
    const content = new Array(200).fill(7);
    expect(parseDer(u8(tlv(0x04, content)), 1000)?.end).toBe(203);
    const big = new Array(300).fill(7);
    expect(parseDer(u8(tlv(0x04, big)), 1000)?.end).toBe(304);
  });

  const refused: [string, number[]][] = [
    ["an empty input", []],
    ["a lone tag", [0x30]],
    ["an indefinite length", [0x30, 0x80, 0x00, 0x00]],
    ["a long form for a short length", [0x04, 0x81, 0x05, 1, 2, 3, 4, 5]],
    ["a long form with a leading zero byte", [0x04, 0x82, 0x00, 0x81, ...new Array(0x81).fill(0)]],
    ["a three-byte length", [0x04, 0x83, 0x01, 0x00, 0x00]],
    ["a length past the end", [0x04, 0x05, 1, 2]],
    ["a byte after the element", [0x05, 0x00, 0x00]],
    ["a high tag number", [0x1f, 0x81, 0x00, 0x00]],
    ["a high tag number that would read as a short element", [0x9f, 0x01, 0x05]],
    ["the end-of-contents tag", [0x00, 0x00]],
    ["a constructed INTEGER", [0x22, 0x03, 0x02, 0x01, 0x01]],
    ["a constructed OCTET STRING", [0x24, 0x03, 0x04, 0x01, 0x01]],
    ["a primitive SEQUENCE", [0x10, 0x01, 0x00]],
    ["a child running past its parent", [0x30, 0x03, 0x04, 0x05, 0x00, 0x00, 0x00]],
    ["a BOOLEAN that is neither 00 nor FF", [0x01, 0x01, 0x01]],
    ["a two-byte BOOLEAN", [0x01, 0x02, 0x00, 0x00]],
    ["an empty INTEGER", [0x02, 0x00]],
    ["an INTEGER with a needless zero", [0x02, 0x02, 0x00, 0x7f]],
    ["an INTEGER with a needless FF", [0x02, 0x02, 0xff, 0x80]],
    ["a NULL with content", [0x05, 0x01, 0x00]],
    ["an empty OID", [0x06, 0x00]],
    ["an OID arc with a leading 0x80", [0x06, 0x02, 0x80, 0x01]],
    ["an OID that ends mid-arc", [0x06, 0x02, 0x2a, 0x86]],
    ["an empty BIT STRING", [0x03, 0x00]],
    ["a BIT STRING naming 8 unused bits", [0x03, 0x02, 0x08, 0x00]],
    ["a BIT STRING with unused bits and no bits", [0x03, 0x01, 0x01]],
    ["a BIT STRING whose unused bits are set", [0x03, 0x02, 0x01, 0x01]],
  ];
  it.each(refused)("refuses %s", (_name, bytes) => {
    expect(parseDer(u8(bytes), 1000)).toBeNull();
  });

  it("accepts the DER spellings next to each refusal", () => {
    for (const bytes of [
      [0x01, 0x01, 0xff],
      [0x01, 0x01, 0x00],
      [0x02, 0x02, 0x00, 0x80],
      [0x02, 0x02, 0xff, 0x7f],
      [0x02, 0x01, 0x00],
      [0x05, 0x00],
      [0x06, 0x03, 0x2a, 0x86, 0x48],
      [0x03, 0x01, 0x00],
      [0x03, 0x02, 0x01, 0x02],
      [0xa0, 0x03, 0x02, 0x01, 0x02],
      [0x80, 0x01, 0xff],
    ]) {
      expect(parseDer(u8(bytes), 1000), JSON.stringify(bytes)).not.toBeNull();
    }
  });

  it("refuses a length that needs three bytes, whatever the cap", () => {
    const content = new Array(0x10000).fill(0);
    const bytes = u8([0x04, 0x83, 0x01, 0x00, 0x00, ...content]);
    expect(parseDer(bytes, bytes.length)).toBeNull();
  });

  it("refuses input over the cap before reading it", () => {
    const bytes = u8(tlv(0x04, new Array(100).fill(0)));
    expect(parseDer(bytes, bytes.length)).not.toBeNull();
    expect(parseDer(bytes, bytes.length - 1)).toBeNull();
  });

  it("allows depth 8 and refuses depth 9", () => {
    const nest = (n: number): number[] => (n === 1 ? tlv(0x05) : tlv(0x30, nest(n - 1)));
    expect(MAX_DER_DEPTH).toBe(8);
    expect(parseDer(u8(nest(8)), 1000)).not.toBeNull();
    expect(parseDer(u8(nest(9)), 1000)).toBeNull();
  });

  it("counts depth on through DER held inside an OCTET STRING", () => {
    const nest = (n: number): number[] => (n === 1 ? tlv(0x05) : tlv(0x30, nest(n - 1)));
    // An OCTET STRING at depth 3 holding a nest of five reaches depth 8; a nest of six reaches 9.
    const holder = (inner: number) => u8(tlv(0x30, tlv(0x30, tlv(0x04, nest(inner)))));
    const ok = parseDer(holder(5), 1000)?.children?.[0]?.children?.[0];
    const deep = parseDer(holder(6), 1000)?.children?.[0]?.children?.[0];
    expect(ok?.depth).toBe(3);
    expect(ok && encapsulated(ok)).not.toBeNull();
    expect(deep && encapsulated(deep)).toBeNull();
  });

  it("reads DER inside a BIT STRING only when no bits are unused", () => {
    const inside = tlv(0x30, tlv(0x02, [1]));
    const zero = parseDer(u8(tlv(0x03, [0], inside)), 100);
    expect(zero && encapsulated(zero)?.tag).toBe(0x30);
    const unused = parseDer(u8(tlv(0x03, [1], [0x30, 0x00])), 100);
    expect(unused && encapsulated(unused)).toBeNull();
    const notString = parseDer(u8(tlv(0x02, [1])), 100);
    expect(notString && encapsulated(notString)).toBeNull();
  });
});

describe("primitive readers", () => {
  it("reads OIDs as content hex and booleans and small integers", () => {
    expect(oidHex(parseDer(u8([0x06, 0x03, 0x55, 0x1d, 0x13]), 10) ?? undefined)).toBe(OID.basicConstraints);
    expect(oidHex(parseDer(u8([0x05, 0x00]), 10) ?? undefined)).toBeNull();
    expect(readBoolean(parseDer(u8([0x01, 0x01, 0xff]), 10) ?? undefined)).toBe(true);
    expect(readBoolean(parseDer(u8([0x01, 0x01, 0x00]), 10) ?? undefined)).toBe(false);
    expect(readSmallUint(parseDer(u8([0x02, 0x02, 0x00, 0xff]), 10) ?? undefined)).toBe(255);
    expect(readSmallUint(parseDer(u8([0x02, 0x01, 0x80]), 10) ?? undefined)).toBeNull();
    expect(readSmallUint(parseDer(u8([0x02, 0x05, 0x01, 0, 0, 0, 0]), 10) ?? undefined)).toBeNull();
    expect(readSmallUint(parseDer(u8([0x02, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff]), 10) ?? undefined)).toBe(0xffff_ffff);
  });

  const time = (tag: number, text: string) => readTime(parseDer(u8(tlv(tag, ascii(text))), 100) ?? undefined);

  it("reads UTCTime and GeneralizedTime", () => {
    expect(time(TAG.UTC_TIME, "250101000000Z")).toBe(Date.UTC(2025, 0, 1));
    expect(time(TAG.UTC_TIME, "491231235959Z")).toBe(Date.UTC(2049, 11, 31, 23, 59, 59));
    expect(time(TAG.UTC_TIME, "500101000000Z")).toBe(Date.UTC(1950, 0, 1));
    expect(time(TAG.UTC_TIME, "240229120000Z")).toBe(Date.UTC(2024, 1, 29, 12));
    expect(time(TAG.GENERALIZED_TIME, "20600101000000Z")).toBe(Date.UTC(2060, 0, 1));
    expect(time(TAG.GENERALIZED_TIME, "99991231235959Z")).toBe(Date.UTC(9999, 11, 31, 23, 59, 59));
  });

  // The date and the time apart, so no line holds a bare run of twelve digits.
  const newYear = (time: string) => `250101${time}`;
  it.each([
    [TAG.UTC_TIME, "2501010000Z"],
    [TAG.UTC_TIME, newYear("000000")],
    [TAG.UTC_TIME, newYear("000000+0000")],
    [TAG.UTC_TIME, newYear("000000.5Z")],
    [TAG.UTC_TIME, "250431000000Z"],
    [TAG.UTC_TIME, "250229000000Z"],
    [TAG.UTC_TIME, "250100000000Z"],
    [TAG.UTC_TIME, "251301000000Z"],
    [TAG.UTC_TIME, "250101240000Z"],
    [TAG.UTC_TIME, "250101006000Z"],
    [TAG.UTC_TIME, "250101000060Z"],
    [TAG.UTC_TIME, "2501010000-0Z"],
    [TAG.GENERALIZED_TIME, "250101000000Z"],
    [TAG.GENERALIZED_TIME, "00490101000000Z"],
    [TAG.GENERALIZED_TIME, "20250101000000.000Z"],
  ])("refuses the time %s %s", (tag, text) => {
    expect(time(tag, text)).toBeNull();
  });

  it("refuses a time of the wrong type", () => {
    expect(time(TAG.UTF8_STRING, "250101000000Z")).toBeNull();
  });

  // Certificate validity is read through the kernel's own calendar. Code loaded later that replaces the Date global
  // cannot move a certificate's notAfter, and so cannot keep an expired attestation chain valid.
  it("reads the same time under a forged Date global", () => {
    const real = time(TAG.GENERALIZED_TIME, "20271001000000Z");
    const utc = time(TAG.UTC_TIME, "271001000000Z");
    expect(real).toBe(Date.UTC(2027, 9, 1));
    const Real = globalThis.Date;
    const shift = 30 * 86_400_000;
    class Forged extends Real {
      static override UTC(...args: Parameters<DateConstructor["UTC"]>): number {
        return Real.UTC(...args) + shift;
      }
    }
    globalThis.Date = Forged as unknown as DateConstructor;
    try {
      expect(Date.UTC(2027, 9, 1)).toBe(Real.UTC(2027, 9, 1) + shift);
      expect(time(TAG.GENERALIZED_TIME, "20271001000000Z")).toBe(real);
      expect(time(TAG.UTC_TIME, "271001000000Z")).toBe(utc);
      // And a day the month does not have is still refused, not read through the forged calendar.
      expect(time(TAG.UTC_TIME, "250229000000Z")).toBeNull();
    } finally {
      globalThis.Date = Real;
    }
  });
});

// Signature AlgorithmIdentifiers, as DER hex, and the digest each names (Ed25519 names none).
const DIGESTS: Record<string, string | null> = {
  "300a06082a8648ce3d040302": "sha256",
  "300a06082a8648ce3d040303": "sha384",
  "300a06082a8648ce3d040304": "sha512",
  "300d06092a864886f70d01010b0500": "sha256",
  "300d06092a864886f70d01010c0500": "sha384",
  "300d06092a864886f70d01010d0500": "sha512",
  "300506032b6570": null,
};

describe("certificates", () => {
  it("has the fixtures the generator writes", () => {
    expect(CERT_FILES.length).toBeGreaterThanOrEqual(30);
  });

  it.each(CERT_FILES)("%s reads and agrees with the platform's own reader", (file) => {
    const der = pemDer(file);
    const c = readCertificate(der);
    const x = new X509Certificate(der);
    expect(c).not.toBeNull();
    if (c === null) return;
    expect(Buffer.from(c.der).equals(der)).toBe(true);
    expect(c.version).toBe(3);
    expect(c.not_before_ms).toBe(x.validFromDate.getTime());
    expect(c.not_after_ms).toBe(x.validToDate.getTime());
    expect(Buffer.from(c.spki).equals(x.publicKey.export({ type: "spki", format: "der" }))).toBe(true);
    const bc = basicConstraints(c);
    // The platform calls a certificate a CA when basicConstraints says so and key usage, if present, allows signing
    // certificates.
    expect(bc !== null && bc !== "absent" && bc.ca && keyCertSign(c) !== false).toBe(x.ca);

    const details = x.publicKey.asymmetricKeyDetails ?? {};
    switch (x.publicKey.asymmetricKeyType) {
      case "ec":
        expect(c.key).toEqual({
          kind: "ec",
          curve: { prime256v1: "P-256", secp384r1: "P-384", secp521r1: "P-521" }[details.namedCurve ?? ""],
        });
        break;
      case "rsa":
        expect(c.key).toEqual({ kind: "rsa", bits: details.modulusLength });
        break;
      case "ed25519":
        expect(c.key).toEqual({ kind: "ed25519" });
        break;
      default:
        throw new Error(`unexpected key type in ${file}`);
    }

    // The signed part is exactly the bytes the issuer signed: a self-signed root verifies with its own key.
    if (file.startsWith("root-")) {
      expect(x.verify(x.publicKey)).toBe(true);
      const digest = DIGESTS[Buffer.from(c.signature_algorithm).toString("hex")];
      expect(digest).not.toBeUndefined();
      const key = createPublicKey({ key: Buffer.from(c.spki), format: "der", type: "spki" });
      expect(verify(digest ?? null, c.tbs, key, c.signature)).toBe(true);
    }
  });

  it("reads the leaf's OU, AAGUID and constraints", () => {
    const leaf = cert("leaf-a");
    expect(nameAttributes(leaf.subject_name, OID.organizationalUnit)).toEqual(["Authenticator Attestation"]);
    expect(Buffer.from(aaguidExtension(leaf) as Uint8Array).toString("hex")).toBe("f1d0c0de00004000800000000000000a");
    expect(basicConstraints(leaf)).toEqual({ ca: false, path_len: null });
    expect(keyCertSign(leaf)).toBe("absent");
    expect(Buffer.from(aaguidExtension(cert("leaf-a-aaguid-b")) as Uint8Array).toString("hex")).toMatch(/0b$/);
    expect(aaguidExtension(cert("leaf-a-noaaguid"))).toBe("absent");
    expect(nameAttributes(cert("leaf-a-noou").subject_name, OID.organizationalUnit)).toEqual([]);
    expect(
      cert("leaf-a-critical")
        .extensions.filter((e) => e.critical)
        .map((e) => e.oid),
    ).toEqual([OID.basicConstraints, "2b06010401868d1f01"]);
  });

  it("reads CA constraints and key usage", () => {
    expect(basicConstraints(cert("inter-a"))).toEqual({ ca: true, path_len: 0 });
    expect(keyCertSign(cert("inter-a"))).toBe(true);
    expect(basicConstraints(cert("inter-a-deep"))).toEqual({ ca: true, path_len: null });
    expect(keyCertSign(cert("inter-a-nokcs"))).toBe(false);
    expect(basicConstraints(cert("root-a"))).toEqual({ ca: true, path_len: null });
  });

  it("reads a GeneralizedTime past 2049", () => {
    expect(cert("root-a").not_after_ms).toBe(Date.UTC(2060, 0, 1));
  });

  it("refuses a certificate over 4 KiB before reading it", () => {
    expect(MAX_CERTIFICATE_BYTES).toBe(4096);
    const padded = u8(tlv(0x30, tlv(0x04, new Array(4100).fill(0))));
    expect(readCertificate(padded)).toBeNull();
  });

  it("refuses a byte after the certificate, and a cut-short one", () => {
    const der = pemDer("leaf-a.pem");
    expect(readCertificate(Buffer.concat([der, Buffer.from([0])]))).toBeNull();
    expect(readCertificate(der.subarray(0, der.length - 1))).toBeNull();
  });

  it("refuses when the inner and outer signature algorithms differ", () => {
    const der = Buffer.from(pemDer("leaf-a.pem"));
    // The outer AlgorithmIdentifier is the last one in the certificate: ecdsa-with-SHA256 becomes ...SHA384.
    const alg = Buffer.from("300a06082a8648ce3d040302", "hex");
    const at = der.lastIndexOf(alg);
    der[at + alg.length - 1] = 0x03;
    expect(readCertificate(der)).toBeNull();
  });

  // Hand-built certificates for the structural rules. Signatures are not checked here, only shape.
  const ALG = [...Buffer.from("300a06082a8648ce3d040302", "hex")];
  const NAME = tlv(0x30, tlv(0x31, tlv(0x30, tlv(0x06, [0x55, 0x04, 0x03]), tlv(0x0c, ascii("x")))));
  const VALIDITY = tlv(0x30, tlv(0x17, ascii("250101000000Z")), tlv(0x17, ascii("300101000000Z")));
  const SPKI = [...cert("leaf-a").spki];
  const ext = (oid: number[], critical: boolean | null, value: number[]) =>
    tlv(0x30, tlv(0x06, oid), ...(critical === null ? [] : [tlv(0x01, [critical ? 0xff : 0x00])]), tlv(0x04, value));
  const BC = [0x55, 0x1d, 0x13];
  const AAGUID = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xe5, 0x1c, 0x01, 0x01, 0x04];
  function build(opts: { version?: number | null; extensions?: number[][] | null; extra?: number[][] } = {}) {
    const version = opts.version === undefined ? 2 : opts.version;
    const tbs = tlv(
      0x30,
      ...(version === null ? [] : [tlv(0xa0, tlv(0x02, [version]))]),
      tlv(0x02, [1]),
      ALG,
      NAME,
      VALIDITY,
      NAME,
      SPKI,
      ...(opts.extra ?? []),
      ...(opts.extensions === null ? [] : [tlv(0xa3, tlv(0x30, ...(opts.extensions ?? [ext(BC, true, tlv(0x30))])))]),
    );
    return u8(tlv(0x30, tbs, ALG, tlv(0x03, [0], [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])));
  }

  it("reads a hand-built certificate", () => {
    const c = readCertificate(build());
    expect(c?.version).toBe(3);
    expect(c && basicConstraints(c)).toEqual({ ca: false, path_len: null });
    expect(readCertificate(build({ version: null, extensions: null }))?.version).toBe(1);
  });

  it("refuses extensions outside version 3, unique identifiers, and duplicate extensions", () => {
    expect(readCertificate(build({ version: 1 }))).toBeNull();
    expect(readCertificate(build({ version: null }))).toBeNull();
    expect(readCertificate(build({ version: 3 }))).toBeNull();
    expect(readCertificate(build({ extra: [tlv(0x81, [0, 1])] }))).toBeNull();
    expect(readCertificate(build({ extensions: [] }))).toBeNull();
    expect(readCertificate(build({ extensions: [ext(BC, null, tlv(0x30)), ext(BC, null, tlv(0x30))] }))).toBeNull();
  });

  it("reads an explicit non-critical flag, and refuses a malformed extension", () => {
    const c = readCertificate(build({ extensions: [ext(BC, false, tlv(0x30))] }));
    expect(c?.extensions[0]?.critical).toBe(false);
    expect(readCertificate(build({ extensions: [tlv(0x30, tlv(0x06, BC))] }))).toBeNull();
    expect(
      readCertificate(build({ extensions: [tlv(0x30, tlv(0x06, BC), tlv(0x02, [1]), tlv(0x04, []))] })),
    ).toBeNull();
  });

  it("reads basicConstraints strictly", () => {
    const bc = (value: number[]) => {
      const c = readCertificate(build({ extensions: [ext(BC, true, value)] }));
      return c === null ? "unreadable" : basicConstraints(c);
    };
    expect(bc(tlv(0x30, tlv(0x01, [0xff]), tlv(0x02, [3])))).toEqual({ ca: true, path_len: 3 });
    expect(bc(tlv(0x30, tlv(0x02, [3])))).toEqual({ ca: false, path_len: 3 });
    expect(bc(tlv(0x30, tlv(0x01, [0xff]), tlv(0x02, [1]), tlv(0x02, [1])))).toBeNull();
    expect(bc(tlv(0x31))).toBeNull();
    expect(bc(tlv(0x30, tlv(0x02, [0x80])))).toBeNull();
    expect(bc([0x30])).toBeNull();
    const deep = (n: number): number[] => (n === 0 ? tlv(0x05) : tlv(0x30, deep(n - 1)));
    expect(bc(deep(2))).toBeNull();
  });

  it("reads the AAGUID extension strictly", () => {
    const aaguid = (critical: boolean, value: number[]) => {
      const c = readCertificate(build({ extensions: [ext(AAGUID, critical, value)] }));
      return c === null ? "unreadable" : aaguidExtension(c);
    };
    const sixteen = new Array(16).fill(0xab);
    expect(aaguid(false, tlv(0x04, sixteen))).toEqual(u8(sixteen));
    expect(aaguid(true, tlv(0x04, sixteen))).toBeNull();
    expect(aaguid(false, tlv(0x04, sixteen.slice(1)))).toBeNull();
    expect(aaguid(false, tlv(0x04, [...sixteen, 0]))).toBeNull();
    expect(aaguid(false, sixteen)).toBeNull();
    expect(aaguid(false, tlv(0x30, tlv(0x04, sixteen)))).toBeNull();
  });

  it("reads key usage strictly", () => {
    const ku = (value: number[]) => {
      const c = readCertificate(build({ extensions: [ext([0x55, 0x1d, 0x0f], true, value)] }));
      return c === null ? "unreadable" : keyCertSign(c);
    };
    expect(ku(tlv(0x03, [0x01, 0x06]))).toBe(true);
    expect(ku(tlv(0x03, [0x07, 0x80]))).toBe(false);
    expect(ku(tlv(0x03, [0x00]))).toBe(false);
    expect(ku(tlv(0x04, [0x01, 0x06]))).toBeNull();
  });

  it("refuses an attribute value that is not a UTF8String or PrintableString", () => {
    const name = parseDer(
      u8(tlv(0x30, tlv(0x31, tlv(0x30, tlv(0x06, [0x55, 0x04, 0x0b]), tlv(0x16, ascii("x")))))),
      100,
    );
    expect(name && nameAttributes(name, OID.organizationalUnit)).toBeNull();
    const bad = parseDer(
      u8(tlv(0x30, tlv(0x31, tlv(0x30, tlv(0x06, [0x55, 0x04, 0x0b]), tlv(0x0c, [0xc0, 0x80]))))),
      100,
    );
    expect(bad && nameAttributes(bad, OID.organizationalUnit)).toBeNull();
  });

  it("calls a key it does not know unknown", () => {
    const spki = (alg: number[], key: number[]) => {
      const tbsSpki = tlv(0x30, alg, tlv(0x03, [0], key));
      const tbs = tlv(0x30, tlv(0x02, [1]), ALG, NAME, VALIDITY, NAME, tbsSpki);
      return readCertificate(u8(tlv(0x30, tbs, ALG, tlv(0x03, [0], [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]))))
        ?.key;
    };
    const ec = (curve: number[]) => tlv(0x30, tlv(0x06, [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]), tlv(0x06, curve));
    const p256 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    expect(spki(ec(p256), [0x04, ...new Array(64).fill(1)])).toEqual({ kind: "ec", curve: "P-256" });
    expect(spki(ec(p256), [0x02, ...new Array(32).fill(1)])).toEqual({ kind: "unknown" });
    expect(spki(ec(p256), [0x04, ...new Array(63).fill(1)])).toEqual({ kind: "unknown" });
    expect(spki(ec([0x2b, 0x81, 0x04, 0x00, 0x0a]), [0x04, ...new Array(64).fill(1)])).toEqual({ kind: "unknown" });
    expect(spki(tlv(0x30, tlv(0x06, [0x2b, 0x65, 0x70])), new Array(32).fill(1))).toEqual({ kind: "ed25519" });
    expect(spki(tlv(0x30, tlv(0x06, [0x2b, 0x65, 0x70]), tlv(0x05)), new Array(32).fill(1))).toEqual({
      kind: "unknown",
    });
    expect(spki(tlv(0x30, tlv(0x06, [0x2b, 0x65, 0x71])), new Array(57).fill(1))).toEqual({ kind: "unknown" });
    const rsaAlg = tlv(0x30, tlv(0x06, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]), tlv(0x05));
    const modulus = [0x00, 0x80, ...new Array(255).fill(1)];
    expect(spki(rsaAlg, tlv(0x30, tlv(0x02, modulus), tlv(0x02, [1, 0, 1])))).toEqual({ kind: "rsa", bits: 2048 });
    expect(spki(rsaAlg, tlv(0x30, tlv(0x02, [0x7f, ...new Array(255).fill(1)]), tlv(0x02, [3])))).toEqual({
      kind: "rsa",
      bits: 2047,
    });
    expect(spki(rsaAlg, tlv(0x30, tlv(0x02, [0x80, 1]), tlv(0x02, [3])))).toEqual({ kind: "unknown" });
    expect(spki(rsaAlg, tlv(0x30, tlv(0x02, modulus)))).toEqual({ kind: "unknown" });
  });

  it("never throws, whatever the bytes, and reads only what it was given", () => {
    const sources = CERT_FILES.map((f) => pemDer(f));
    property({ runs: 3000, seed: 0x5ec0de }, (rand) => {
      const base = Buffer.from(sources[rand.int(0, sources.length - 1)] as Buffer);
      const edits = rand.int(1, 4);
      let bytes: Buffer = base;
      for (let e = 0; e < edits; e += 1) {
        const at = rand.int(0, bytes.length - 1);
        const choice = rand.int(0, 2);
        if (choice === 0) bytes[at] = rand.int(0, 255);
        else if (choice === 1) bytes = bytes.subarray(0, at);
        else bytes = Buffer.concat([bytes.subarray(0, at), Buffer.from([rand.int(0, 255)]), bytes.subarray(at)]);
        if (bytes.length === 0) break;
      }
      const c = readCertificate(bytes);
      if (c !== null) {
        expect(Buffer.from(c.der).equals(bytes)).toBe(true);
        basicConstraints(c);
        keyCertSign(c);
        aaguidExtension(c);
        nameAttributes(c.subject_name, OID.organizationalUnit);
      }
    });
  });
});

import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import {
  ASN_TABLE_FILE,
  type AsnRange,
  AsnTableError,
  type AsnTableHeader,
  encodeAsnTable,
  loadAsnTable,
  parseAsnTable,
  showAsn,
} from "./asn.js";

// The prefix-to-ASN table (A1.8 "Attribution; honestly"): built from a public-domain dataset, shipped in the signed
// release, and every ASN it answers carries the table's build date.

const HEADER: AsnTableHeader = {
  built: "2026-10-19",
  source: "iptoasn-combined",
  licence: "PDDL-1.0",
  source_sha256: "a".repeat(64),
};

const V4: AsnRange[] = [
  { start: "1.0.0.0", end: "1.0.0.255", asn: 13335 },
  { start: "8.8.8.0", end: "8.8.8.255", asn: 15169 },
  { start: "203.0.113.0", end: "203.0.113.127", asn: 64500 },
];
const V6: AsnRange[] = [
  { start: "2001:db8::", end: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", asn: 64501 },
  { start: "2606:4700::", end: "2606:4700:ffff:ffff:ffff:ffff:ffff:ffff", asn: 13335 },
];

const table = () => parseAsnTable(encodeAsnTable(HEADER, V4, V6));

describe("prefix-to-ASN lookup", () => {
  it("answers an address inside a range, at both ends, and nothing just outside", () => {
    const t = table();
    expect(t.lookup("8.8.8.8")?.asn).toBe(15169);
    expect(t.lookup("1.0.0.0")?.asn).toBe(13335);
    expect(t.lookup("1.0.0.255")?.asn).toBe(13335);
    expect(t.lookup("1.0.1.0")).toBeNull();
    expect(t.lookup("203.0.113.128")).toBeNull();
    expect(t.lookup("0.0.0.0")).toBeNull();
    expect(t.lookup("255.255.255.255")).toBeNull();
  });

  it("answers IPv6, and an IPv4-mapped IPv6 address as its IPv4 address", () => {
    const t = table();
    expect(t.lookup("2606:4700:4700::1111")?.asn).toBe(13335);
    expect(t.lookup("2001:db8::1")?.asn).toBe(64501);
    expect(t.lookup("2001:db9::1")).toBeNull();
    expect(t.lookup("::ffff:8.8.8.8")?.asn).toBe(15169);
  });

  it("answers nothing for text that is not an address: attacker text never reaches a lookup result", () => {
    const t = table();
    for (const bad of ["", "8.8.8", "8.8.8.8.8", "999.1.1.1", "8.8.8.8 ", "evil.example", "1.0.0.0/24", "::g"]) {
      expect(t.lookup(bad), bad).toBeNull();
    }
  });

  it("carries the table's build date on every answer, and nothing else: no name, no place", () => {
    const t = table();
    const a = t.lookup("8.8.8.8");
    expect(a).toEqual({ asn: 15169, table_date: "2026-10-19" });
    expect(Object.keys(a ?? {}).sort()).toEqual(["asn", "table_date"]);
    expect(showAsn(a as NonNullable<typeof a>)).toBe("AS15169 (table of 2026-10-19)");
    expect(t.header).toEqual({ ...HEADER, v4: 3, v6: 2 });
  });
});

describe("the table's bytes", () => {
  it("encodes deterministically", () => {
    expect(encodeAsnTable(HEADER, V4, V6).equals(encodeAsnTable(HEADER, V4, V6))).toBe(true);
    expect(encodeAsnTable(HEADER, V4, V6).equals(encodeAsnTable({ ...HEADER, built: "2026-10-20" }, V4, V6))).toBe(
      false,
    );
  });

  it("refuses ranges that are unsorted, overlapping, reversed, of the wrong family or without an ASN", () => {
    const bad: [AsnRange[], AsnRange[]][] = [
      [[V4[1] as AsnRange, V4[0] as AsnRange], []],
      [[V4[0] as AsnRange, { start: "1.0.0.255", end: "1.0.1.0", asn: 1 }], []],
      [[{ start: "1.0.0.9", end: "1.0.0.1", asn: 1 }], []],
      [[{ start: "2001:db8::", end: "2001:db8::1", asn: 1 }], []],
      [[], [{ start: "1.0.0.0", end: "1.0.0.1", asn: 1 }]],
      [[{ start: "1.0.0.0", end: "1.0.0.1", asn: 0 }], []],
      [[{ start: "1.0.0.0", end: "1.0.0.1", asn: 4294967295 }], []],
      [[{ start: "1.0.0.0", end: "1.0.0.1", asn: 1.5 }], []],
    ];
    for (const [v4, v6] of bad) expect(() => encodeAsnTable(HEADER, v4, v6)).toThrow(AsnTableError);
  });

  it("refuses a header that is not a date, a public-domain licence, a known source or a digest", () => {
    for (const h of [
      { ...HEADER, built: "2026-13-01" },
      { ...HEADER, built: "19 Oct 2026" },
      { ...HEADER, licence: "CC-BY-4.0" },
      { ...HEADER, source: "someone-else" },
      { ...HEADER, source_sha256: "A".repeat(64) },
    ]) {
      expect(() => encodeAsnTable(h as AsnTableHeader, V4, V6)).toThrow(AsnTableError);
    }
  });

  it("refuses bytes that are truncated, extended, mislabeled or out of order", () => {
    const good = encodeAsnTable(HEADER, V4, V6);
    expect(() => parseAsnTable(good.subarray(0, good.length - 1))).toThrow(AsnTableError);
    expect(() => parseAsnTable(Buffer.concat([good, Buffer.from([0])]))).toThrow(AsnTableError);
    expect(() =>
      parseAsnTable(Buffer.from(good.toString("latin1").replace("wardensec-asn 1", "wardensec-asn 2"), "latin1")),
    ).toThrow(AsnTableError);
    expect(() => parseAsnTable(Buffer.from(good.toString("latin1").replace("v4 3\n", "v4 2\n"), "latin1"))).toThrow(
      AsnTableError,
    );
    // Swap the first two IPv4 records: the order check sees it.
    const text = good.toString("latin1");
    const at = text.indexOf("end\n") + 4;
    const swapped = Buffer.from(good);
    good.copy(swapped, at, at + 12, at + 24);
    good.copy(swapped, at + 12, at, at + 12);
    expect(() => parseAsnTable(swapped)).toThrow(AsnTableError);
    expect(() => parseAsnTable(Buffer.alloc(0))).toThrow(AsnTableError);
  });
});

describe("loading the shipped table", () => {
  it("names the release file", () => {
    expect(ASN_TABLE_FILE).toBe("asn-prefixes.bin");
  });

  it("reports a missing or damaged table as a closed reason, never a throw: no table means no ASN, not no watch", () => {
    const dir = makeTempDir("warden-asn-");
    try {
      expect(loadAsnTable(join(dir, ASN_TABLE_FILE))).toEqual({ ok: false, reason: "missing" });
      writeFileSync(join(dir, ASN_TABLE_FILE), "not a table");
      expect(loadAsnTable(join(dir, ASN_TABLE_FILE))).toEqual({ ok: false, reason: "malformed" });
      writeFileSync(join(dir, ASN_TABLE_FILE), encodeAsnTable(HEADER, V4, V6));
      const r = loadAsnTable(join(dir, ASN_TABLE_FILE));
      expect(r.ok && r.table.lookup("8.8.8.8")).toEqual({ asn: 15169, table_date: "2026-10-19" });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

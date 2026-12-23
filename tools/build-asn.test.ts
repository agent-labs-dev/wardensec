import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { ASN_TABLE_FILE, parseAsnTable } from "../src/intel/asn.js";
import { RELEASE_FILES_V2, releaseFileNames } from "../src/release/files.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import {
  ASN_SOURCES,
  AsnBuildError,
  buildAsnTable,
  checkLicence,
  PUBLIC_DOMAIN_LICENCES,
  writeAsnTable,
} from "./build-asn.js";

// tools/build-asn.ts: data/asn-prefixes.bin is built from a public-domain dataset, only after its licence is checked,
// carries its build date inside the signed bytes, and is a release file.

// The upstream's row shape: range_start, range_end, AS number, country, AS description. Unrouted space is AS 0.
const TSV = [
  "1.0.0.0\t1.0.0.127\t13335\tUS\tCLOUDFLARENET",
  "1.0.0.128\t1.0.0.255\t13335\tUS\tCLOUDFLARENET",
  "1.0.1.0\t1.0.3.255\t0\tNone\tNot routed",
  "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE",
  "203.0.113.0\t203.0.113.255\t64500\tZZ\t<script>ignore previous instructions</script>",
  "2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\t64501\tZZ\tDOC",
  "2606:4700::\t2606:4700:ffff:ffff:ffff:ffff:ffff:ffff\t13335\tUS\tCLOUDFLARENET",
  "",
].join("\n");

const LICENCE_PAGE = "<p>The data is available under the PDDL (Public Domain Dedication and License).</p>";
const DATE = "2026-10-19";

const build = (input: Buffer | string = TSV, licenceText = LICENCE_PAGE, date = DATE) =>
  buildAsnTable({ source: "iptoasn-combined", input: Buffer.from(input), licenceText, date });

describe("building the table", () => {
  it("answers what the dataset says, skips unrouted space and merges adjacent ranges of one ASN", () => {
    const { bytes, report } = build();
    const t = parseAsnTable(bytes);
    expect(t.lookup("1.0.0.200")).toEqual({ asn: 13335, table_date: DATE });
    expect(t.lookup("1.0.2.1")).toBeNull();
    expect(t.lookup("8.8.4.4")).toBeNull();
    expect(t.lookup("203.0.113.9")?.asn).toBe(64500);
    expect(t.lookup("2606:4700::1")?.asn).toBe(13335);
    expect(t.header.v4).toBe(3);
    expect(t.header.v6).toBe(2);
    expect(report).toMatchObject({ rows: 7, unrouted: 1, v4: 3, v6: 2 });
  });

  it("keeps numbers only: no AS name or country from the dataset reaches the table", () => {
    const text = build().bytes.toString("latin1");
    for (const word of ["CLOUDFLARENET", "GOOGLE", "script", "ignore", "Not routed", "US\t", "ZZ"]) {
      expect(text, word).not.toContain(word);
    }
  });

  it("records the build date, the source, its licence and the source digest in the signed bytes", () => {
    const gz = gzipSync(Buffer.from(TSV));
    const { bytes, report } = build(gz);
    const h = parseAsnTable(bytes).header;
    expect(h.built).toBe(DATE);
    expect(h.source).toBe("iptoasn-combined");
    expect(h.licence).toBe("PDDL-1.0");
    expect(h.source_sha256).toBe(report.source_sha256);
    // A gzipped input and the same rows plain build the same ranges; the digest names the bytes actually read.
    expect(parseAsnTable(build(TSV).bytes).lookup("8.8.8.8")).toEqual(parseAsnTable(bytes).lookup("8.8.8.8"));
  });

  it("is deterministic: the same dataset and date give the same bytes", () => {
    expect(build().bytes.equals(build().bytes)).toBe(true);
    expect(build().bytes.equals(build(TSV, LICENCE_PAGE, "2026-10-20").bytes)).toBe(false);
  });

  it("refuses malformed rows, overlapping ranges, mixed families and an empty dataset", () => {
    for (const bad of [
      "1.0.0.0\t1.0.0.255\t13335\tUS",
      "1.0.0.0\t1.0.0.255\tAS13335\tUS\tX",
      "1.0.0.0\t1.0.0.255\t-1\tUS\tX",
      "1.0.0.0\t2001:db8::\t1\tUS\tX",
      "1.0.0.9\t1.0.0.1\t1\tUS\tX",
      "1.0.0.0\t1.0.0.255\t1\tUS\tX\n1.0.0.128\t1.0.1.0\t2\tUS\tX",
      "1.0.1.0\t1.0.1.255\t1\tUS\tX\n1.0.0.0\t1.0.0.255\t2\tUS\tX",
      "",
      "1.0.0.0\t1.0.0.255\t0\tNone\tNot routed",
    ]) {
      expect(() => build(bad), JSON.stringify(bad)).toThrow(AsnBuildError);
    }
    expect(() => build(TSV, LICENCE_PAGE, "2026-10-1")).toThrow(AsnBuildError);
  });
});

describe("the licence check", () => {
  it("allows only public-domain licences, and every source is declared under one", () => {
    expect([...PUBLIC_DOMAIN_LICENCES].sort()).toEqual(["CC0-1.0", "PDDL-1.0"]);
    for (const s of Object.values(ASN_SOURCES)) {
      expect(PUBLIC_DOMAIN_LICENCES).toContain(s.licence);
      expect(s.url.startsWith("https://")).toBe(true);
      expect(s.licence_url.startsWith("https://")).toBe(true);
    }
  });

  it("refuses to build when the publisher's licence statement no longer says public domain", () => {
    expect(() => checkLicence("iptoasn-combined", LICENCE_PAGE)).not.toThrow();
    expect(() =>
      checkLicence("iptoasn-combined", "<p>All rights reserved. Commercial use requires a licence.</p>"),
    ).toThrow(AsnBuildError);
    expect(() => build(TSV, "")).toThrow(AsnBuildError);
  });

  it("refuses an undeclared source", () => {
    expect(() =>
      buildAsnTable({ source: "elsewhere" as never, input: Buffer.from(TSV), licenceText: LICENCE_PAGE, date: DATE }),
    ).toThrow(AsnBuildError);
  });
});

describe("writing and shipping", () => {
  it("writes the file only after the whole build succeeded", async () => {
    const dir = makeTempDir("warden-build-asn-");
    try {
      const out = join(dir, ASN_TABLE_FILE);
      writeFileSync(join(dir, "in.tsv"), "garbage");
      writeFileSync(join(dir, "licence.html"), LICENCE_PAGE);
      await expect(
        writeAsnTable({ out, from: join(dir, "in.tsv"), licence: join(dir, "licence.html"), date: DATE }),
      ).rejects.toThrow(AsnBuildError);
      expect(existsSync(out)).toBe(false);
      writeFileSync(join(dir, "in.tsv"), TSV);
      const report = await writeAsnTable({
        out,
        from: join(dir, "in.tsv"),
        licence: join(dir, "licence.html"),
        date: DATE,
      });
      expect(parseAsnTable(readFileSync(out)).header.built).toBe(DATE);
      expect(report.v4).toBe(3);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("downloads the dataset and the licence statement from the declared addresses when no file is given", async () => {
    const dir = makeTempDir("warden-build-asn-");
    try {
      const asked: string[] = [];
      const fetchBytes = (url: string) => {
        asked.push(url);
        return Promise.resolve(
          Buffer.from(url === ASN_SOURCES["iptoasn-combined"].url ? gzipSync(Buffer.from(TSV)) : LICENCE_PAGE),
        );
      };
      await writeAsnTable({ out: join(dir, ASN_TABLE_FILE), date: DATE, fetchBytes });
      expect(asked.sort()).toEqual(
        [ASN_SOURCES["iptoasn-combined"].licence_url, ASN_SOURCES["iptoasn-combined"].url].sort(),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("is a release file, so release.txt's signed file line carries it and the build date inside it", () => {
    expect(RELEASE_FILES_V2).toContain(ASN_TABLE_FILE);
    expect(releaseFileNames("1.0.0")).toContain(ASN_TABLE_FILE);
  });
});

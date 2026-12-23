import { describe, expect, it } from "vitest";
import type { IsoDateTime } from "../../model/primitives.js";
import {
  parsePurl,
  parseSbom,
  readSboms,
  SBOM_COMPONENTS_MAX,
  SBOM_FILE_MAX_BYTES,
  SBOM_TOTAL_BYTES_MAX,
} from "./sbom.js";

// CycloneDX from Inspector's SBOM export, bounded, quarantined, never authoritative for absence.

const AT = "2026-10-22T06:00:00.000Z" as IsoDateTime;
const IMAGE = `arn:aws:ecr:eu-west-1:123456789012:repository/orders/sha256:${"ab".repeat(32)}`;
const enc = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
const bom = (components: unknown[], meta: unknown = { name: IMAGE }) => ({
  bomFormat: "CycloneDX",
  specVersion: "1.4",
  metadata: { component: meta },
  components,
});

describe("parsePurl", () => {
  it("reads the type, namespace, name, version and distro of the ecosystems the matcher knows", () => {
    expect(parsePurl("pkg:npm/%40scope/left-pad@1.3.0")).toEqual({
      ecosystem: "npm",
      name: "@scope/left-pad",
      version: "1.3.0",
    });
    expect(parsePurl("pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12")).toEqual({
      ecosystem: "deb",
      name: "openssl",
      version: "3.0.11-1~deb12u2",
      distro: "debian-12",
    });
    expect(parsePurl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")).toMatchObject({
      ecosystem: "maven",
      name: "org.apache.logging.log4j:log4j-core",
    });
    expect(parsePurl("pkg:golang/github.com/gin-gonic/gin@v1.9.0")).toMatchObject({ name: "github.com/gin-gonic/gin" });
    expect(parsePurl("pkg:pypi/requests@2.31.0#sub/path")).toMatchObject({ ecosystem: "pypi", version: "2.31.0" });
  });

  it("refuses what it cannot place", () => {
    for (const bad of [
      "npm/left-pad@1.0.0",
      "pkg:npm/left-pad",
      "pkg:unknown/x@1",
      "pkg:npm/%E0%A4%A@1",
      `pkg:npm/${"a".repeat(1100)}@1`,
    ])
      expect(parsePurl(bad), bad).toBe(null);
  });
});

describe("parseSbom", () => {
  it("emits sw.package rows with source sbom, the file path and component hashes, and never claims absence", () => {
    const r = parseSbom(
      enc(
        bom([
          {
            type: "library",
            name: "left-pad",
            version: "1.3.0",
            purl: "pkg:npm/left-pad@1.3.0",
            hashes: [
              { alg: "SHA-256", content: "AB".repeat(32) },
              { alg: "CRC32", content: "00" },
            ],
            properties: [
              { name: "amazon:inspector:sbom_scanner:path", value: "app/node_modules/left-pad/package.json" },
            ],
          },
          { type: "library", name: "openssl", purl: "pkg:deb/debian/openssl@3.0.11?distro=debian-12" },
        ]),
      ),
      AT,
    );
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.file.resource).toBe(IMAGE);
    expect(r.file.authoritative_for_absence).toBe(false);
    expect(r.file.components.map((c) => [c.package.source, c.package.purl.ecosystem, c.package.purl.name])).toEqual([
      ["sbom", "npm", "left-pad"],
      ["sbom", "deb", "openssl"],
    ]);
    expect(r.file.components[0]?.path).toBe("app/node_modules/left-pad/package.json");
    expect(r.file.components[0]?.hashes).toEqual([{ alg: "SHA-256", content: "ab".repeat(32) }]);
    expect(r.file.components[0]?.package.reported_by).toBe("scanner");
    expect(r.file.dropped).toBe(0);
  });

  it("takes the resource from the export's own property before the component name, and the key last", () => {
    const meta = {
      name: "ignored",
      properties: [{ name: "amazon:inspector:sbom_exporter:resource_arn", value: IMAGE }],
    };
    const a = parseSbom(enc(bom([], meta)), AT);
    expect(a.ok && a.file.resource).toBe(IMAGE);
    const b = parseSbom(enc(bom([], {})), AT, "sbom/raw/fn-orders.json");
    expect(b.ok && b.file.resource).toBe("sbom/raw/fn-orders.json");
    expect(parseSbom(enc(bom([], {})), AT)).toEqual({ ok: false, reason: "no_resource" });
  });

  it("refuses hostile files whole: oversized, not strict JSON, not CycloneDX, too deep, too many components", () => {
    expect(parseSbom(new Uint8Array(SBOM_FILE_MAX_BYTES + 1), AT)).toEqual({ ok: false, reason: "too_large" });
    expect(parseSbom(new TextEncoder().encode('{"bomFormat":"CycloneDX","bomFormat":"x"}'), AT)).toEqual({
      ok: false,
      reason: "not_json",
    });
    expect(parseSbom(new Uint8Array([0xff, 0xfe, 0x00]), AT)).toEqual({ ok: false, reason: "not_json" });
    expect(parseSbom(enc({ bomFormat: "SPDX", components: [] }), AT)).toEqual({ ok: false, reason: "not_cyclonedx" });
    let deep: unknown = 1;
    for (let i = 0; i < 40; i++) deep = [deep];
    expect(parseSbom(enc({ ...bom([]), extra: deep }), AT)).toEqual({ ok: false, reason: "not_json" });
    const many = Array.from({ length: SBOM_COMPONENTS_MAX + 1 }, () => ({}));
    expect(parseSbom(enc(bom(many)), AT)).toEqual({ ok: false, reason: "too_many" });
  });

  it("drops and counts a component whose name, version, path or purl is off its shape, and keeps the rest", () => {
    const r = parseSbom(
      enc(
        bom([
          { purl: "pkg:npm/ok@1.0.0", properties: [{ name: "x:path", value: "bad\npath" }] },
          { purl: `pkg:npm/long@${"9".repeat(200)}` },
          { purl: "pkg:npm/a\u0000b@1.0.0" },
          { purl: 7 },
          {},
        ]),
      ),
      AT,
    );
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.file.components.map((c) => c.package.purl.name)).toEqual(["ok"]);
    expect(r.file.components[0]?.path).toBeUndefined();
    expect(r.file.dropped).toBe(4);
    // A control character in the resource name is not a resource.
    expect(parseSbom(enc(bom([], { name: "arn:aws:x\u0007" })), AT)).toEqual({ ok: false, reason: "no_resource" });
  });
});

describe("readSboms", () => {
  const OLD = "2026-10-15T05:00:00.000Z";
  const DAY_AGO = "2026-10-21T05:00:00.000Z";
  const TODAY = "2026-10-22T05:00:00.000Z";
  const store = (entries: [string, Uint8Array, string][]) => {
    const asked: string[] = [];
    const objects = {
      list: (prefix: string) =>
        Promise.resolve(
          entries
            .filter(([k]) => k.startsWith(prefix))
            .map(([key, b, last_modified]) => ({ key, size: b.length, last_modified: last_modified as IsoDateTime })),
        ),
      get: (key: string, max: number) => {
        asked.push(`${key} ${max}`);
        return Promise.resolve(entries.find(([k]) => k === key)?.[1] ?? null);
      },
    };
    return { objects, asked };
  };

  it("reads the newest export's files, counts the refused ones by reason, and never the bytes", async () => {
    const { objects, asked } = store([
      ["sbom/raw/r1/image-a.json", enc(bom([{ purl: "pkg:npm/left-pad@1.3.0" }])), TODAY],
      ["sbom/raw/r1/image-b.json", new TextEncoder().encode("not json"), TODAY],
      ["sbom/raw/r1/manifest.txt", new Uint8Array([1]), TODAY],
      ["head", new Uint8Array([1]), TODAY],
    ]);
    const r = await readSboms(objects, AT);
    expect(r.files.map((f) => f.components.length)).toEqual([1]);
    expect(r.refused).toEqual({ not_json: 1 });
    expect(asked).toEqual([
      `sbom/raw/r1/image-a.json ${SBOM_FILE_MAX_BYTES}`,
      `sbom/raw/r1/image-b.json ${SBOM_FILE_MAX_BYTES}`,
    ]);
    expect(JSON.stringify(r)).not.toContain("not json");
  });

  it("reads only the newest export and stamps each row with the export time, not the read time", async () => {
    const { objects, asked } = store([
      ["sbom/raw/old/image-a.json", enc(bom([{ purl: "pkg:npm/left-pad@1.0.0" }])), OLD],
      ["sbom/raw/new/image-a.json", enc(bom([{ purl: "pkg:npm/left-pad@1.3.0" }])), TODAY],
    ]);
    const r = await readSboms(objects, AT);
    expect(asked).toEqual([`sbom/raw/new/image-a.json ${SBOM_FILE_MAX_BYTES}`]);
    expect(r.files.map((f) => f.components[0]?.package.purl.version)).toEqual(["1.3.0"]);
    expect(r.files[0]?.exported_at).toBe(TODAY);
    expect(r.files[0]?.components[0]?.package.captured_at).toBe(TODAY);
    expect(r).toMatchObject({ exported_at: TODAY, superseded: 1, pending: 0 });
    expect(r.fault).toBeUndefined();
  });

  it("leaves an export still being written for the next run and reads the last settled one", async () => {
    const { objects } = store([
      ["sbom/raw/yday/a.json", enc(bom([{ purl: "pkg:npm/a@1.0.0" }])), DAY_AGO],
      ["sbom/raw/now/a.json", enc(bom([{ purl: "pkg:npm/a@2.0.0" }])), "2026-10-22T05:50:00.000Z"],
    ]);
    const r = await readSboms(objects, AT);
    expect(r).toMatchObject({ pending: 1, exported_at: DAY_AGO });
    expect(r.files[0]?.components[0]?.package.purl.version).toBe("1.0.0");
  });

  it("refuses two exports in one day as ambiguous, so a crafted export cannot crowd out the real one", async () => {
    const { objects, asked } = store([
      ["sbom/raw/real/a.json", enc(bom([{ purl: "pkg:npm/a@1.0.0" }])), TODAY],
      ["sbom/raw/crafted/a.json", enc(bom([])), "2026-10-22T05:10:00.000Z"],
    ]);
    const r = await readSboms(objects, AT);
    expect(r.fault).toBe("ambiguous_export");
    expect(r.files).toEqual([]);
    expect(asked).toEqual([]);
  });

  it("stops at the total byte budget and records it as a fault", async () => {
    const big = new Uint8Array(SBOM_FILE_MAX_BYTES);
    const entries: [string, Uint8Array, string][] = [];
    for (let i = 0; i < 10; i++) entries.push([`sbom/raw/r/${String(i).padStart(2, "0")}.json`, big, TODAY]);
    const { objects, asked } = store(entries);
    const r = await readSboms(objects, AT);
    expect(r.fault).toBe("budget");
    expect(asked.length).toBe(SBOM_TOTAL_BYTES_MAX / SBOM_FILE_MAX_BYTES);
  });
});

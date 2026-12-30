import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { pathToFileURL } from "node:url";
import ts from "typescript";
import { afterAll, describe, expect, it } from "vitest";
import { CONSOLE_FONTS, fontBytes } from "../src/console/fonts.js";
import { asnTableCandidates, encodeAsnTable, loadShippedAsnTable } from "../src/intel/asn.js";
import { loadPinnedPsl } from "../src/model/psl.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { loadSourceNames, SOURCE_NAMES_FILE, sourceNamesCandidates } from "../src/vulns/match/source-names.js";
import {
  ASSETS,
  BASELINE_ROOT_ASSETS,
  copyAssets,
  copyOptionalAssets,
  copyRootAssets,
  FONT_ASSETS,
  OPTIONAL_ROOT_ASSETS,
  ROOT,
  ROOT_ASSETS,
  SECTION,
} from "./copy-assets.js";
import { specifiers } from "./layers.js";
import { BUILD_TSCONFIG, readProject, stripYamlComments } from "./release/shipped.js";

const dir = makeTempDir("warden-copy-assets-");
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe("tools/copy-assets", () => {
  it("keeps relative imports and re-exports of the production project inside src so they stay inside dist", () => {
    const { files } = readProject(ROOT, BUILD_TSCONFIG);
    const src = pathToFileURL(join(ROOT, "src") + sep).href;
    const outside: string[] = [];
    for (const file of files) {
      if (!file.endsWith(".ts")) continue;
      const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest);
      // The open-core guard checks computed loads against the reviewed package loaders.
      for (const spec of specifiers(source)) {
        if (spec.startsWith(".") && !new URL(spec, pathToFileURL(file)).href.startsWith(src)) {
          outside.push(`${relative(ROOT, file)} -> ${spec}`);
        }
      }
    }
    expect(outside).toEqual([]);
  });

  it("normalizes copied and rendered assets even when the source or destination is group writable", () => {
    const src = join(dir, "mode-src");
    const dist = join(dir, "mode-dist");
    mkdirSync(src);
    mkdirSync(dist);
    const files = ["data.txt", "data.yaml"];
    for (const file of files) {
      for (const base of [src, dist]) {
        writeFileSync(join(base, file), "data: value\n");
        chmodSync(join(base, file), 0o664);
      }
    }
    copyAssets(src, dist, files);
    for (const file of files) {
      expect(statSync(join(dist, file)).mode & 0o777).toBe(0o644);
      expect(statSync(join(src, file)).mode & 0o777).toBe(0o664);
    }
  });

  it("copies every listed asset byte-for-byte into dist", () => {
    const dist = join(dir, "dist");
    mkdirSync(dist);
    const report = copyAssets(join(ROOT, "src"), dist);
    expect(SECTION).toBe("§8.13");
    expect(report.copied).toEqual([...ASSETS]);
    expect(report.bytes).toBeGreaterThan(0);
    for (const rel of ASSETS) {
      const source = readFileSync(join(ROOT, "src", rel));
      // A YAML asset ships without its comments; every other asset byte for byte.
      expect(readFileSync(join(dist, rel))).toEqual(
        rel.endsWith(".yaml") ? Buffer.from(stripYamlComments(source.toString("utf8"))) : source,
      );
    }
  });

  it("copies the standalone WDP2 verifier into dist where compiled publication modules import it", async () => {
    const dist = join(dir, "dist-wdp2");
    mkdirSync(dist);
    const report = copyAssets(join(ROOT, "src"), dist);
    expect(report.copied).toContain("proof/wdp2/wdproof-verify.mjs");
    const copied = join(dist, "proof", "wdp2", "wdproof-verify.mjs");
    expect(existsSync(copied)).toBe(true);
    const mod = (await import(pathToFileURL(copied).href)) as { verifyWdproof?: unknown };
    expect(typeof mod.verifyWdproof).toBe("function");
  });

  it("refuses a missing dist and a missing asset without creating anything", () => {
    expect(() => copyAssets(join(ROOT, "src"), join(dir, "absent"))).toThrow(/run tsc/);
    const dist = join(dir, "dist2");
    mkdirSync(dist);
    expect(() => copyAssets(join(ROOT, "src"), dist, ["rules/nope.yaml"])).toThrow(/asset missing/);
    expect(existsSync(join(dist, "rules"))).toBe(false);
  });

  it("produces dist/data/public-suffix-list.dat, byte for byte, where the compiled list loader finds it", () => {
    const dist = join(dir, "dist3");
    mkdirSync(dist);
    const report = copyRootAssets(ROOT, dist);
    expect(ROOT_ASSETS.slice(0, 3)).toEqual([
      "data/public-suffix-list.dat",
      "data/ip-ranges.json",
      "data/threat-feeds/manifest.json",
    ]);
    // added techniques.json, the map `selfplay --verify` reads by default; data/rcp-services.json;
    // data/narrative-lexicon.txt.
    expect(ROOT_ASSETS).toHaveLength(14);
    expect(ROOT_ASSETS).toContain("techniques.json");
    expect(ROOT_ASSETS).toContain("data/model-prices.json");
    expect(ROOT_ASSETS).toContain("data/narrative-lexicon.txt");
    expect(ROOT_ASSETS).toContain(`data/${SOURCE_NAMES_FILE}`);
    expect(report.copied).toEqual([...ROOT_ASSETS]);
    expect(readFileSync(join(dist, "data", "public-suffix-list.dat"))).toEqual(
      readFileSync(join(ROOT, "data", "public-suffix-list.dat")),
    );
    const compiled = pathToFileURL(join(dist, "model", "psl.js")).href;
    expect(loadPinnedPsl({ env: {}, moduleUrl: compiled }).version).toBe("2026-09-08_12-18-37_UTC");
    const matcher = pathToFileURL(join(dist, "vulns", "match", "source-names.js")).href;
    expect(sourceNamesCandidates(matcher)[0]).toBe(join(dist, "data", SOURCE_NAMES_FILE));
    expect(loadSourceNames("debian-12", sourceNamesCandidates(matcher)).get("libssl3")).toBe("openssl");
  });

  it("ships the ASN table where the compiled loader finds it, and names it when the tree has none (W07)", () => {
    expect(OPTIONAL_ROOT_ASSETS).toEqual(["data/asn-prefixes.bin"]);
    const root = join(dir, "root5");
    mkdirSync(join(root, "data"), { recursive: true });
    const dist = join(dir, "dist5");
    mkdirSync(dist);
    expect(copyOptionalAssets(root, dist)).toMatchObject({ copied: [], absent: ["data/asn-prefixes.bin"] });
    const compiled = pathToFileURL(join(dist, "intel", "asn.js")).href;
    expect(loadShippedAsnTable(asnTableCandidates(compiled))).toEqual({ ok: false, reason: "missing" });
    const table = encodeAsnTable(
      { built: "2026-10-01", source: "iptoasn-combined", licence: "PDDL-1.0", source_sha256: "a".repeat(64) },
      [{ start: "198.51.100.0", end: "198.51.100.255", asn: 64500 }],
      [],
    );
    writeFileSync(join(root, "data", "asn-prefixes.bin"), table);
    expect(copyOptionalAssets(root, dist)).toMatchObject({ copied: ["data/asn-prefixes.bin"], absent: [] });
    const loaded = loadShippedAsnTable(asnTableCandidates(compiled));
    expect(loaded.ok && loaded.table.lookup("198.51.100.7")).toEqual({ asn: 64500, table_date: "2026-10-01" });
  });

  it("ships the advisory baseline in the image when the tree holds it, and names it when it does not", () => {
    expect(BASELINE_ROOT_ASSETS).toHaveLength(27);
    expect(BASELINE_ROOT_ASSETS.every((a) => a.startsWith("data/advisories/"))).toBe(true);
    const root = join(dir, "root-adv");
    mkdirSync(join(root, "data", "advisories"), { recursive: true });
    const dist = join(dir, "dist-adv");
    mkdirSync(dist);
    expect(copyOptionalAssets(root, dist, BASELINE_ROOT_ASSETS)).toMatchObject({ copied: [] });
    for (const rel of BASELINE_ROOT_ASSETS) writeFileSync(join(root, rel), rel);
    const report = copyOptionalAssets(root, dist, BASELINE_ROOT_ASSETS);
    expect(report.copied).toEqual([...BASELINE_ROOT_ASSETS]);
    expect(report.absent).toEqual([]);
    expect(readFileSync(join(dist, "data/advisories/delegation"), "utf8")).toBe("data/advisories/delegation");
  });

  it("produces dist/assets/fonts, byte for byte, where the compiled console finds and verifies each face", () => {
    const dist = join(dir, "dist4");
    mkdirSync(dist);
    const report = copyRootAssets(ROOT, dist, FONT_ASSETS);
    expect(report.copied).toEqual([...FONT_ASSETS]);
    expect(FONT_ASSETS).toContain("assets/fonts/SHA256SUMS");
    const compiled = pathToFileURL(join(dist, "console", "fonts.js")).href;
    for (const face of CONSOLE_FONTS) {
      expect(readFileSync(join(dist, "assets", "fonts", face.file))).toEqual(
        readFileSync(join(ROOT, "assets", "fonts", face.file)),
      );
      expect(fontBytes(face, { moduleUrl: compiled }), face.file).not.toBeNull();
    }
  });
});

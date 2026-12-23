import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { packChart } from "../../tools/release/chart-pack.js";
import { stripYamlComments } from "../../tools/release/shipped.js";
import { gzipFixed, writeTar } from "../../tools/release/tar.js";
import { readChart } from "../chart/render.js";
import { ChartArchiveError, chartFilesOf, MAX_CHART_UNPACKED } from "./blob.js";

// The release's chart archive, read with bounds: hash first, then a capped inflate, then only the chart's own files.

const DIR = fileURLToPath(new URL("../../charts/wardensec", import.meta.url));
const packed = packChart(DIR, 1_700_000_000);
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

describe("the chart archive", () => {
  it("reads the packed chart back to the files in the repository", () => {
    const files = chartFilesOf(new Uint8Array(packed.tgz), packed.tgzSha256);
    const repo = readChart(DIR);
    expect(files.chartYaml).toBe(stripYamlComments(repo.chartYaml));
    expect(files.valuesYaml).toBe(stripYamlComments(repo.valuesYaml));
    expect([...files.templates.keys()].sort()).toEqual([...repo.templates.keys()].sort());
  });

  it("refuses bytes that are not the release's chart before inflating them", () => {
    expect(() => chartFilesOf(new Uint8Array(packed.tgz), "0".repeat(64))).toThrow(ChartArchiveError);
  });

  it("refuses an archive that inflates past the bound", () => {
    const bomb = gzipSync(Buffer.alloc(MAX_CHART_UNPACKED + 1024));
    expect(bomb.length).toBeLessThan(4 * 1024 * 1024);
    expect(() => chartFilesOf(new Uint8Array(bomb), sha(bomb))).toThrow(/bound/);
  });

  it("refuses a chart with no templates", () => {
    const noTemplates = gzipFixed(
      writeTar(
        [
          { path: "wardensec/Chart.yaml", data: Buffer.from("name: wardensec\n") },
          { path: "wardensec/values.yaml", data: Buffer.from("{}\n") },
          { path: "wardensec/values.schema.json", data: Buffer.from("{}") },
        ],
        0,
      ),
    );
    expect(() => chartFilesOf(new Uint8Array(noTemplates), sha(noTemplates))).toThrow(/no templates/);
  });
});

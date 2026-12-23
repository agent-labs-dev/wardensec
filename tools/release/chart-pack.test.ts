import { createHash } from "node:crypto";
import { cpSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { ChartError, chartManifests, packChart, releasedChartManifests } from "./chart-pack.js";
import { stripYamlComments } from "./shipped.js";

// the chart's manifests, the templates reconcile renders and the hands apply, travel in the chart archive, whose `file`
// line and `chart` line release.txt carries and the ceremony signs. The reader hands them out only from an archive that
// is the one the release names.

const CHART = fileURLToPath(new URL("../../charts/wardensec", import.meta.url));
const SDE = 1_760_000_000;
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

let tmp: string;
beforeEach(() => {
  tmp = makeTempDir("wd-chart-pack-");
});
afterEach(() => rmSync(tmp, { recursive: true, force: true }));

function line(p: ReturnType<typeof packChart>) {
  return { version: p.version, tgz_sha256: p.tgzSha256, oci_manifest: p.manifestDigest };
}

describe("chartManifests", () => {
  it("lists every template of the chart, by name, with the hash of the source bytes as shipped (no comments)", () => {
    const p = packChart(CHART, SDE);
    const want = readdirSync(join(CHART, "templates"))
      .filter((f) => f.endsWith(".yaml"))
      .sort()
      .map((f) => ({
        name: `templates/${f}`,
        sha256: sha(Buffer.from(stripYamlComments(readFileSync(join(CHART, "templates", f), "utf8")))),
      }));
    expect(want.length).toBeGreaterThan(10);
    expect(chartManifests(p.tgz).map(({ name, sha256 }) => ({ name, sha256 }))).toEqual(want);
  });
});

describe("releasedChartManifests", () => {
  it("hands out the manifests of the archive the release's chart line names", () => {
    const p = packChart(CHART, SDE);
    const got = releasedChartManifests(p.tgz, line(p), SDE);
    expect(got.map((m) => m.name)).toEqual(chartManifests(p.tgz).map((m) => m.name));
    expect(got.every((m) => m.bytes.length > 0)).toBe(true);
  });

  it("refuses an archive with a manifest edited after the build", () => {
    const signed = packChart(CHART, SDE);
    const dir = join(tmp, "chart");
    cpSync(CHART, dir, { recursive: true });
    const f = join(dir, "templates", "console.yaml");
    // A comment is not shipped, so the edit is one the archive keeps: a further document.
    writeFileSync(f, `${readFileSync(f, "utf8")}---\n`);
    const edited = packChart(dir, SDE);
    expect(() => releasedChartManifests(edited.tgz, line(signed), SDE)).toThrow(ChartError);
    expect(() => releasedChartManifests(edited.tgz, line(signed), SDE)).toThrow(/not the release's chart/);
  });

  it("refuses a chart line whose OCI manifest or version is not the archive's", () => {
    const p = packChart(CHART, SDE);
    expect(() => releasedChartManifests(p.tgz, { ...line(p), oci_manifest: `sha256:${"0".repeat(64)}` }, SDE)).toThrow(
      ChartError,
    );
    expect(() => releasedChartManifests(p.tgz, line(p), SDE + 1)).toThrow(ChartError);
    expect(() => releasedChartManifests(p.tgz, { ...line(p), version: "9.9.9" }, SDE)).toThrow(ChartError);
  });
});

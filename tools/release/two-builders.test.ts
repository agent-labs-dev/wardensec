import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { releaseFileNames } from "../../src/release/files.js";
import { formsAgree, parseManifest } from "../../src/release/manifest.js";
import { manifestOfText } from "../../src/release/manifest-of.js";
import { parseReleaseText } from "../../src/release/text.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { assembleLegacy } from "./__fixtures__/legacy-assembly.js";
import { dpkg, ociTar } from "./__fixtures__/oci.js";
import { gatedBody, skillFixture } from "./__fixtures__/tree.js";
import { AssembleError, digestSet, prepare, type ReleaseFacts, sourceDelta } from "./assemble.js";
import { packChart } from "./chart-pack.js";
import { agreedDigestSet, compareDigestSets, DigestSetMismatch } from "./two-builders.js";

// The ceremony comparison stops on any difference and names the file;
// assembly refuses unless both builders' digest sets (CI and the one ceremony machine) are equal, and equal to the
// files it assembles.

const SDE = 1_760_000_000;
const COMMIT = "0123456789abcdef0123456789abcdef01234567";
const CHART = fileURLToPath(new URL("../../charts/wardensec", import.meta.url));
const TEMPLATE = 'AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  Queue:\n    Type: AWS::SQS::Queue\n';

const facts: ReleaseFacts = {
  release: "v0.1.0",
  seq: 3,
  channel: "stable",
  commit: COMMIT,
  sourceDateEpoch: SDE,
  root: 1,
  from: 2,
  rollbackFloor: 2,
  schema: {
    authority: { writes: 1, reads_min: 1 },
    config: { writes: 1, reads_min: 1 },
    ledger: { writes: 1, reads_min: 1 },
    state: { writes: 1, reads_min: 1 },
  },
  minLauncher: 1,
};

/** A release directory as a builder leaves it: every release file but the assembled ones, built deterministically. */
function builtTree(): string {
  const dir = makeTempDir("wd-assemble-");
  const chart = packChart(CHART, SDE);
  for (const name of releaseFileNames(chart.version)) {
    if (name === "provenance.intoto.json" || name === "image-index.json") continue;
    let body: Buffer = Buffer.from(`${name}\n`);
    if (name === "warden-install.md") body = Buffer.from(skillFixture(facts.release));
    if (name.endsWith(".yaml")) body = Buffer.from(TEMPLATE);
    body = gatedBody(name, "") ?? body;
    if (name === chart.name) body = chart.tgz;
    if (name === "image-linux-amd64.oci.tar") body = ociTar([[dpkg("libc6", "2.36", "amd64")]]);
    if (name === "image-linux-arm64.oci.tar") body = ociTar([[dpkg("libc6", "2.36", "arm64")]], "arm64");
    writeFileSync(join(dir, name), body);
  }
  prepare(dir);
  return dir;
}

let a: string;
let b: string;
beforeEach(() => {
  a = builtTree();
  b = builtTree();
});
afterEach(() => {
  rmSync(a, { recursive: true, force: true });
  rmSync(b, { recursive: true, force: true });
});

describe("digest sets", () => {
  it("are byte-identical from two builds in two directories", () => {
    expect(digestSet(a).equals(digestSet(b))).toBe(true);
    expect(digestSet(a).toString("latin1")).toMatch(/^file acts\.json sha256:[0-9a-f]{64} \d+\n/);
    expect(digestSet(a).toString("latin1").endsWith("\nend\n")).toBe(true);
    expect(digestSet(a).toString("latin1")).not.toContain("provenance.intoto.json");
  });

  it("the comparison stops on a difference and names the first differing file", () => {
    writeFileSync(join(b, "params.json"), "tampered\n");
    writeFileSync(join(b, "sbom.spdx.json"), "tampered\n");
    expect(() => compareDigestSets(digestSet(a), digestSet(b), "ci")).toThrow(DigestSetMismatch);
    expect(() => compareDigestSets(digestSet(a), digestSet(b), "ci")).toThrow(/params\.json/);
  });

  it("names a file one side lacks", () => {
    const short = Buffer.from(
      digestSet(a)
        .toString("latin1")
        .replace(/^file acts\.json .*\n/, ""),
      "latin1",
    );
    expect(() => compareDigestSets(digestSet(a), short, "ceremony-b")).toThrow(/acts\.json/);
  });

  it("refuses a tree with a file missing or an extra file", () => {
    rmSync(join(a, "detection.json"));
    expect(() => digestSet(a)).toThrow(/detection\.json/);
    writeFileSync(join(b, "extra.bin"), "x");
    expect(() => digestSet(b)).toThrow(/extra\.bin/);
  });

  it("agree only when both are byte-equal", () => {
    const d = digestSet(a);
    expect(agreedDigestSet([d, Buffer.from(d)])).toMatch(/^[0-9a-f]{64}$/);
    const other = Buffer.from(d.toString("latin1").replace(/sha256:[0-9a-f]/, "sha256:z"), "latin1");
    expect(() => agreedDigestSet([d, other])).toThrow(DigestSetMismatch);
    expect(() => agreedDigestSet([d])).toThrow(DigestSetMismatch);
    expect(() => agreedDigestSet([d, d, d])).toThrow(DigestSetMismatch);
  });
});

describe("assemble", () => {
  const root = fileURLToPath(new URL("../../", import.meta.url));

  it("writes provenance, release.json and release.txt that agree, when both builders agree", () => {
    const d = digestSet(a);
    const out = assembleLegacy(a, facts, { ci: d, "ceremony-a": Buffer.from(d) }, root);
    const json = readFileSync(join(a, "release.json"));
    const text = readFileSync(join(a, "release.txt"));
    const m = parseManifest(json);
    expect(m.ok).toBe(true);
    if (!m.ok) return;
    expect(formsAgree(m.manifest, text)).toBe(true);
    expect(parseReleaseText(text).ok).toBe(true);
    // Setup derives release.json from the signed release.txt alone: the assembler's bytes, exactly.
    const derived = manifestOfText(text);
    expect(derived.ok && derived.json.equals(json)).toBe(true);
    expect(m.manifest.builders.map((x) => x.digest_set_sha256)).toEqual([out.digestSetSha256, out.digestSetSha256]);
    expect(m.manifest.builders.map((x) => x.id)).toEqual(["ci", "ceremony-a"]);
    expect(m.manifest.chart.version).toBe("0.1.0");
    expect(m.manifest.files["wardensec-hub.yaml"]?.delivery).toEqual(["bucket"]);
    expect(m.manifest.files["wardensec-base.yaml"]?.delivery).toEqual(["inline"]);
    expect(m.manifest.files["warden-0.1.0.tgz"]?.delivery).toEqual(["bucket", "registry"]);
    // Assembling the second tree gives the same bytes.
    assembleLegacy(b, facts, { ci: d, "ceremony-a": d }, root);
    expect(readFileSync(join(b, "release.txt")).equals(text)).toBe(true);
    expect(
      readFileSync(join(b, "provenance.intoto.json")).equals(readFileSync(join(a, "provenance.intoto.json"))),
    ).toBe(true);
  });

  it("refuses unless both digest sets are equal, and equal to the files it assembles", () => {
    const d = digestSet(a);
    writeFileSync(join(b, "params.json"), "tampered\n");
    const other = digestSet(b);
    expect(() => assembleLegacy(a, facts, { ci: d, "ceremony-a": other }, root)).toThrow(/params\.json/);
    expect(() => assembleLegacy(b, facts, { ci: d, "ceremony-a": d }, root)).toThrow(/params\.json/);
  });

  it("refuses a template of a forbidden shape", () => {
    writeFileSync(
      join(a, "wardensec-edge.yaml"),
      `${TEMPLATE}  Check:\n    Type: Custom::Anything\n    Properties:\n      ServiceToken: x\n`,
    );
    const d = digestSet(a);
    expect(() => assembleLegacy(a, facts, { ci: d, "ceremony-a": d }, root)).toThrow(AssembleError);
    expect(() => assembleLegacy(a, facts, { ci: d, "ceremony-a": d }, root)).toThrow(/Custom::Anything/);
  });
});

describe("source delta", () => {
  it("lists only the changed files under the trust paths, sorted, with a count", () => {
    const text = sourceDelta(
      [
        "src/gate/apply/params.ts",
        "README.md",
        "src/authority/kernel/data/license-keys.json",
        "tools/release/build.ts",
        "src/console/page.ts",
        "charts/wardensec/values.yaml",
        "tools/param-class.ts",
      ],
      "1111111111111111111111111111111111111111",
      COMMIT,
    ).toString("utf8");
    expect(text.split("\n")).toEqual([
      `source-delta 1111111111111111111111111111111111111111..${COMMIT} 5`,
      "charts/wardensec/values.yaml",
      "src/authority/kernel/data/license-keys.json",
      "src/gate/apply/params.ts",
      "tools/param-class.ts",
      "tools/release/build.ts",
      "end",
      "",
    ]);
  });

  it("refuses a path that could break a line", () => {
    expect(() => sourceDelta(["src/gate/a\nb.ts"], COMMIT, COMMIT)).toThrow(AssembleError);
  });
});

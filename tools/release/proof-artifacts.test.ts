import { readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { PLATFORMS } from "../../src/release/text.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { assembleLegacy } from "./__fixtures__/legacy-assembly.js";
import { FIXTURE_SDE, writeTree } from "./__fixtures__/tree.js";
import { digestSet, type ReleaseFacts } from "./assemble.js";
import { compareProofArtifacts, PROOF_ARTIFACTS } from "./proof-artifacts.js";
import { sbom } from "./sbom.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const facts: ReleaseFacts = {
  release: "v0.1.0",
  seq: 2,
  channel: "stable",
  commit: "1".repeat(40),
  sourceDateEpoch: FIXTURE_SDE,
  root: 1,
  from: 1,
  rollbackFloor: 1,
  schema: {
    authority: { writes: 1, reads_min: 1 },
    config: { writes: 1, reads_min: 1 },
    ledger: { writes: 1, reads_min: 1 },
    state: { writes: 1, reads_min: 1 },
  },
  minLauncher: 1,
};

function built() {
  const dir = writeTree(makeTempDir("proof-artefacts-"), { release: facts.release });
  const doc = sbom({
    release: facts.release,
    sourceDateEpoch: facts.sourceDateEpoch,
    lockfiles: ["package-lock.json", "setup/package-lock.json"].map((path) => ({
      path,
      bytes: readFileSync(join(ROOT, path)),
    })),
    productLicense: readFileSync(join(ROOT, "LICENSE")),
    runtimeImages: PLATFORMS.map((platform) => ({
      platform,
      tar: readFileSync(join(dir, `image-${platform.replace("/", "-")}.oci.tar`)),
    })),
  });
  writeFileSync(join(dir, "sbom.spdx.json"), doc);
  const set = digestSet(dir);
  assembleLegacy(dir, facts, { ci: set, "ceremony-a": set }, ROOT);
  return dir;
}

describe("proof page release artefacts", () => {
  it("finds byte-for-byte equality between the release fixture and a separately generated tree", () => {
    const reference = built();
    const regenerated = built();
    expect(compareProofArtifacts(reference, regenerated)).toEqual([]);
    expect(() => compareProofArtifacts(reference, reference)).toThrow(/separate directories/);
  });

  it.each(PROOF_ARTIFACTS)("reports changed bytes, an empty file and a missing file in %s", (file) => {
    const reference = built();
    const regenerated = built();
    const path = join(regenerated, file);
    writeFileSync(path, Buffer.concat([readFileSync(path), Buffer.from("\n")]));
    expect(compareProofArtifacts(reference, regenerated)).toEqual([{ file, problem: "bytes differ" }]);
    writeFileSync(path, "");
    expect(compareProofArtifacts(reference, regenerated)).toEqual([{ file, problem: "regenerated file is empty" }]);
    unlinkSync(path);
    expect(compareProofArtifacts(reference, regenerated)).toEqual([
      { file, problem: "regenerated file is unreadable" },
    ]);
  });
});

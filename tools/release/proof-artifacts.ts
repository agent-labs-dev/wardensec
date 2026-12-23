import { readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { RELEASE_NOTICES_FILE } from "./notices.js";

export const PROOF_ARTIFACTS = [
  "sbom.spdx.json",
  "provenance.intoto.json",
  "release.txt",
  RELEASE_NOTICES_FILE,
] as const;
type Artifact = (typeof PROOF_ARTIFACTS)[number];

function read(dir: string, file: Artifact, side: "reference" | "regenerated") {
  try {
    const bytes = readFileSync(join(dir, file));
    return bytes.length ? { bytes } : { problem: `${side} file is empty` };
  } catch {
    return { problem: `${side} file is unreadable` };
  }
}

/** The reference release and the independent rehearsal build must give identical bytes for every public artefact. */
export function compareProofArtifacts(reference: string, regenerated: string): { file: Artifact; problem: string }[] {
  const identity = (dir: string) => {
    try {
      return realpathSync(dir);
    } catch {
      return resolve(dir);
    }
  };
  if (identity(reference) === identity(regenerated))
    throw new Error("The reference release and rehearsal build need separate directories.");

  return PROOF_ARTIFACTS.flatMap((file) => {
    const expected = read(reference, file, "reference");
    const actual = read(regenerated, file, "regenerated");
    const problem =
      expected.problem ??
      actual.problem ??
      (expected.bytes && actual.bytes && !expected.bytes.equals(actual.bytes) ? "bytes differ" : undefined);
    return problem ? [{ file, problem }] : [];
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [reference, regenerated, ...extra] = process.argv.slice(2);
  if (!reference || !regenerated || extra.length) {
    process.stderr.write("Usage: proof-artifacts <reference-release-dir> <rehearsal-build-dir>\n");
    process.exitCode = 2;
  } else {
    try {
      const differences = compareProofArtifacts(reference, regenerated);
      if (differences.length) {
        for (const { file, problem } of differences) process.stderr.write(`${file}: ${problem}\n`);
        process.exitCode = 1;
      } else process.stdout.write(`Identical bytes for ${PROOF_ARTIFACTS.join(", ")}.\n`);
    } catch (error) {
      process.stderr.write(`${error instanceof Error ? error.message : "Release comparison failed."}\n`);
      process.exitCode = 1;
    }
  }
}

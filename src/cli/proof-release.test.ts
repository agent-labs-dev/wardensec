import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { type Vector, vectorBytes } from "../proof/wdp2/__fixtures__/vectors.js";
import { verifyWdproof2 } from "../proof/wdp2/verify.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { proofReleaseCommand } from "./proof-release.js";
import { proofReleaseMember } from "./proof-release-evidence.js";

const vectors = JSON.parse(
  readFileSync(new URL("../proof/wdp2/__fixtures__/wdproof-vectors.v2.json", import.meta.url), "utf8"),
).vectors as Vector[];
const valid = vectors.find((vector) => vector.expect.ok);
if (!valid) throw new Error("a valid-signature fixture is required");

describe("release evidence for the offline Proof result", () => {
  it("separates the valid-signature result from full verification", () => {
    const result = verifyWdproof2(vectorBytes(valid), Date.parse(valid.at));
    expect(result).toMatchObject({
      ok: false,
      outcome: "partial",
      sentence: "Signatures valid, release not checked.",
    });
  });

  it("uses exit 3 for a partial result and exit 1 for untrusted evidence", () => {
    const directory = makeTempDir("proof-evidence-");
    try {
      const file = join(directory, "statement.wdproof");
      writeFileSync(file, vectorBytes(valid));
      writeFileSync(join(directory, "root-1.txt"), FIXTURE_ROOT_1);
      writeFileSync(join(directory, "index.txt"), "");
      const at = Date.parse(valid.at);
      const partial = proofReleaseCommand([file, "--json"], at);
      expect(partial.code).toBe(3);
      expect(JSON.parse(partial.out)).toMatchObject({ ok: false, outcome: "partial" });
      const refused = proofReleaseCommand([file, "--release-index", directory, "--json"], at);
      expect(refused.code).toBe(1);
      expect(JSON.parse(refused.out)).toMatchObject({ ok: false, outcome: "not_verified" });
    } finally {
      rmSync(directory, { recursive: true });
    }
  });

  it("refuses a test root before treating the named release as verified", () => {
    const at = Date.parse(valid.at);
    const evidence = {
      root1: Buffer.from(FIXTURE_ROOT_1),
      rotations: [],
      index: { bytes: Buffer.alloc(0), sigs: [] },
    };
    expect(proofReleaseMember({ version: "v0.1.0-alpha.4", release_txt_sha256: "a".repeat(64) }, at, evidence)).toBe(
      false,
    );
    expect(
      verifyWdproof2(vectorBytes(valid), at, (release) => proofReleaseMember(release, at, evidence)),
    ).toMatchObject({
      ok: false,
      outcome: "not_verified",
      code: "release_unverified",
    });
  });
});

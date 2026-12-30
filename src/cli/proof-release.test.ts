// biome-ignore lint/style/noRestrictedImports: the test starts the entry in a process of its own.
import { spawnSync } from "node:child_process";
import { readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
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

  // A Node that does not say which module it was started on leaves import.meta.main undefined.
  it.each([
    { says: true, flags: [] },
    { says: true, flags: ["--preserve-symlinks", "--preserve-symlinks-main"] },
    { says: false, flags: [] },
    { says: false, flags: ["--preserve-symlinks", "--preserve-symlinks-main"] },
  ])(
    "answers when a process is started on it, by its own name or a symlink's, and never when imported (%o)",
    async ({ says, flags }) => {
      const directory = makeTempDir("proof-process-");
      try {
        const entry = join(directory, "proof-release.mjs");
        await build({
          entryPoints: [fileURLToPath(new URL("./proof-release.ts", import.meta.url))],
          outfile: entry,
          bundle: true,
          format: "esm",
          platform: "node",
          target: "node22",
          logLevel: "silent",
          ...(says ? {} : { define: { "import.meta.main": "undefined" } }),
        });
        const file = join(directory, "statement.wdproof");
        writeFileSync(file, "not a proof");
        const link = join(directory, "linked.mjs");
        symlinkSync(entry, link);
        const importer = join(directory, "importer.mjs");
        writeFileSync(importer, 'await import("./linked.mjs");\n');
        const start = (path: string) => {
          const { status, stdout } = spawnSync(process.execPath, [...flags, path, file, "--json"], {
            encoding: "utf8",
            env: { PATH: process.env.PATH },
          });
          return { status, stdout };
        };
        const direct = start(entry);
        expect(direct.status).toBe(1);
        expect(JSON.parse(direct.stdout)).toMatchObject({ ok: false });
        expect(start(link)).toEqual(direct);
        expect(start(importer)).toEqual({ status: 0, stdout: "" });
      } finally {
        rmSync(directory, { recursive: true });
      }
    },
  );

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

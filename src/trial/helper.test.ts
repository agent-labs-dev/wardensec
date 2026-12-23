import { createHash } from "node:crypto";
import { chmod, lstat, readdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { HelperRefused, readVerifiedHelper, stageVerifiedHelper } from "./helper.js";

const bytes = Buffer.from("// helper bytes\n");
const sha256 = createHash("sha256").update(bytes).digest("hex");

async function helper(mode = 0o644) {
  const base = makeTempDir("trial-helper-file-");
  const file = join(base, "trial-viewer.mjs");
  await writeFile(file, bytes);
  await chmod(file, mode);
  return { base, file };
}

it("reads back exactly the signed bytes", async () => {
  const { file } = await helper();
  expect(await readVerifiedHelper(file, sha256)).toEqual(bytes);
});

it.each([
  ["no digest", undefined, "unsigned"],
  ["a malformed digest", "abc", "unsigned"],
  ["another digest", "0".repeat(64), "tampered"],
] as const)("refuses %s", async (_name, digest, problem) => {
  const { file } = await helper();
  await expect(readVerifiedHelper(file, digest)).rejects.toEqual(new HelperRefused(problem));
});

it.each([
  ["writable by its group", 0o664],
  ["writable by everyone", 0o646],
])("refuses a helper %s", async (_name, mode) => {
  const { file } = await helper(mode);
  await expect(readVerifiedHelper(file, sha256)).rejects.toEqual(new HelperRefused("unsafe"));
});

it("refuses a helper reached through a link, a directory, an empty file and a missing one", async () => {
  const { base, file } = await helper();
  await symlink(file, join(base, "linked.mjs"));
  await expect(readVerifiedHelper(join(base, "linked.mjs"), sha256)).rejects.toEqual(new HelperRefused("unsafe"));
  await expect(readVerifiedHelper(base, sha256)).rejects.toEqual(new HelperRefused("unsafe"));
  await writeFile(join(base, "empty.mjs"), "");
  const empty = createHash("sha256").update("").digest("hex");
  await expect(readVerifiedHelper(join(base, "empty.mjs"), empty)).rejects.toEqual(new HelperRefused("unsafe"));
  await expect(readVerifiedHelper(join(base, "absent.mjs"), sha256)).rejects.toEqual(new HelperRefused("missing"));
});

it("stages a private copy of the verified bytes in a mode 0700 directory and removes it", async () => {
  const { base, file } = await helper();
  const staging = join(base, "staging");
  const staged = await stageVerifiedHelper(file, sha256, staging);
  expect((await lstat(staging)).mode & 0o7777).toBe(0o700);
  expect((await lstat(staged.path)).mode & 0o7777).toBe(0o600);
  expect(await readFile(staged.path)).toEqual(bytes);
  await staged.remove();
  expect(await readdir(staging)).toEqual([]);
  await chmod(staging, 0o755);
  await expect(stageVerifiedHelper(file, sha256, staging)).rejects.toMatchObject({ problem: "directory" });
});

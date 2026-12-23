// biome-ignore lint/style/noRestrictedImports: test only. git ls-files is the one list of tracked files; nothing under src/ spawns at run time
import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, readFileSync, readlinkSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { isPublicSnapshot } from "./open-core-paths.js";
import { isAllowedTrackedSymlink } from "./tracked-symlinks.js";

const published = isPublicSnapshot();

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (path: string) => readFileSync(join(ROOT, path), "utf8");
const ENTITY = "Agent Labs Inc.";
// The image's offline test stage copies the tree without .git; the policy jobs, which check out the repository, run
// the whole-tree read.
const NO_GIT = process.env.WD_NO_GIT_HISTORY === "1" && !existsSync(join(ROOT, ".git"));

describe("source licence labels", () => {
  it("ships the published grant only in the public snapshot", () => {
    if (published) {
      expect(read("LICENSE")).toContain("FSL-1.1-ALv2");
      expect(read("LICENSE")).toContain("Apache License, Version 2.0");
      return;
    }
    expect(read("LICENSE").trim()).toBe(
      [
        "Copyright 2026 Agent Labs Inc. All rights reserved.",
        "The publisher and licensor is Agent Labs Inc., 2 Marina Blvd, San Francisco, CA 94123, USA. Use is permitted only under the terms at https://wardensec.ai/legal/terms.",
        "During early access you may run Watch without a license file, in AWS accounts you own or are authorized to protect, under these terms. Defend needs a license file. This permission covers the releases published while it is stated here; later releases may need a license.",
      ].join("\n\n"),
    );
  });

  it.skipIf(NO_GIT)("no tracked file names the retired placeholder copyright holder", { timeout: 180_000 }, () => {
    const retired = new RegExp(["warden", "authors"].join("\\s+"), "i");
    const files = execFileSync("git", ["ls-files", "-z"], { cwd: ROOT, encoding: "utf8", maxBuffer: 1 << 28 })
      .split("\0")
      .filter((path) => path && lstatSync(join(ROOT, path), { throwIfNoEntry: false }) !== undefined);
    expect(files.length).toBeGreaterThan(100);
    const contentOf = (path: string): string => {
      const abs = join(ROOT, path);
      if (lstatSync(abs).isSymbolicLink()) {
        const target = readlinkSync(abs);
        expect(isAllowedTrackedSymlink(path, target), `unexpected tracked symlink: ${path} -> ${target}`).toBe(true);
        return target;
      }
      return readFileSync(abs).toString("latin1");
    };
    expect(files.filter((path) => retired.test(contentOf(path)))).toEqual([]);
  });

  it(`names ${ENTITY} as the author of every package and the vendor of the image`, () => {
    for (const path of ["package.json", "setup/package.json", "launcher/npm/package.json"]) {
      expect((JSON.parse(read(path)) as { author?: string }).author, path).toBe(ENTITY);
    }
    expect(read("Dockerfile")).toContain(`LABEL org.opencontainers.image.vendor="${ENTITY}"`);
  });

  it("both manifests and their lockfiles name the source licence", () => {
    const licence = published ? "FSL-1.1-ALv2" : "UNLICENSED";
    for (const dir of ["", "setup/"]) {
      expect((JSON.parse(read(`${dir}package.json`)) as { license?: string }).license).toBe(licence);
      const lock = JSON.parse(read(`${dir}package-lock.json`)) as { packages: Record<string, { license?: string }> };
      expect(lock.packages[""]?.license).toBe(licence);
    }
  });

  it("keeps the private checkout distinct from the public licences in the README", () => {
    const readme = read("README.md").split("## Licence")[1];
    for (const term of ["FSL-1.1-ALv2", "Apache-2.0", "LicenseRef-Warden-Commercial", "[LICENSE](LICENSE)"])
      expect(readme).toContain(term);
    if (published) expect(readme).toContain("[LICENSE-EE](LICENSE-EE)");
    for (const path of [...(published ? [] : ["LICENSE"]), "package.json", "setup/package.json"]) {
      expect(read(path)).not.toMatch(/apache-2\.0|apache license/i);
    }
  });
});

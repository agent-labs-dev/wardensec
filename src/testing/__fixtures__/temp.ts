import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";

export const TEMP_ROOT_ENV = "WARDEN_TEST_TEMP_ROOT";

export function createTempRoot(): string {
  return mkdtempSync(join(tmpdir(), "wd-test-"));
}

export function removeTempRoot(root: string): void {
  rmSync(root, { recursive: true, force: true, maxRetries: 3 });
}

let standaloneRoot: string | undefined;

export function makeTempDir(prefix: string, parentDir?: string): string {
  if (prefix === "" || prefix === "." || prefix === ".." || basename(prefix) !== prefix) {
    throw new Error("A temporary directory prefix must be a single path component.");
  }
  let root = parentDir ?? process.env[TEMP_ROOT_ENV];
  if (root === undefined) {
    // Fixture generators and benchmarks can also run directly, without Vitest.
    if (standaloneRoot === undefined) {
      const ownedRoot = createTempRoot();
      process.once("exit", () => removeTempRoot(ownedRoot));
      standaloneRoot = ownedRoot;
    }
    root = standaloneRoot;
  }
  return mkdtempSync(join(root, prefix));
}

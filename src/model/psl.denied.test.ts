import { copyFileSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, describe, expect, it, vi } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";

// The setup image runs `node --permission --allow-fs-read=/opt/wardensec`: asking whether a path outside that tree
// exists throws ERR_ACCESS_DENIED instead of answering no. The list ships beside the setup entry point (Dockerfile), and
// the candidates that come before it in the order point outside the tree.
const root = makeTempDir("wd-psl-denied-");
const tree = join(root, "opt", "wardensec");

vi.mock("node:fs", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs")>();
  return {
    ...real,
    existsSync: (p: string) => {
      if (String(p).startsWith(join(root, "opt")) && !String(p).startsWith(`${join(root, "opt", "wardensec")}/setup`)) {
        throw Object.assign(
          new Error("Access to this API has been restricted. Use --allow-fs-read to manage permissions."),
          {
            code: "ERR_ACCESS_DENIED",
          },
        );
      }
      return real.existsSync(p);
    },
  };
});

const { PSL_FILE, loadPinnedPsl, pslCandidates } = await import("./psl.js");

afterAll(() => rmSync(root, { recursive: true, force: true }));

describe("the pinned list in the setup image", () => {
  it("is found beside the setup entry point, and a candidate the permission model denies is a candidate that is not there", () => {
    mkdirSync(join(tree, "setup"), { recursive: true });
    copyFileSync(join(import.meta.dirname, "..", "..", "data", PSL_FILE), join(tree, "setup", PSL_FILE));
    const moduleUrl = pathToFileURL(join(tree, "model", "psl.js")).href;
    expect(pslCandidates({ env: {}, moduleUrl })).toContain(join(tree, "setup", PSL_FILE));
    expect(loadPinnedPsl({ env: {}, moduleUrl }).registrableDomain("wardensec.example-sandbox.click")).toBe(
      "example-sandbox.click",
    );
  });
});

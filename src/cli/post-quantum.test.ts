import { randomUUID } from "node:crypto";
import { readFile, rm, symlink, writeFile } from "node:fs/promises";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ClientFactory } from "../aws/clients.js";
import { ExitCode } from "../model/exit.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { parseArgv } from "./args.js";
import { dispatch } from "./dispatch.js";

function args(out: string, json = false) {
  return ["post-quantum", "--regions", "us-east-1", "--out", out, ...(json ? ["--json"] : [])];
}

afterEach(() => vi.restoreAllMocks());

describe("Watch report output", () => {
  it.each([false, true])(
    "rejects every path and oversized file name before any session read (JSON %s)",
    async (json) => {
      const client = vi.spyOn(ClientFactory.prototype, "client").mockImplementation(() => {
        throw new Error("Unexpected session access");
      });
      const directory = makeTempDir("watch-test-");
      const link = `.watch-test-${randomUUID()}`;
      expect(() => parseArgv(args("watch.html", json))).not.toThrow();
      try {
        await symlink(directory, link, "dir");
        for (const name of [
          "/tmp/watch.html",
          "../watch.html",
          `${link}/watch.html`,
          "a\\b",
          ".",
          "..",
          "a\0b",
          "é".repeat(128),
        ]) {
          expect(await dispatch(args(name, json), { stderr: vi.fn() })).toBe(ExitCode.USAGE);
        }
        expect(client).not.toHaveBeenCalled();
      } finally {
        await rm(link, { force: true });
        await rm(directory, { recursive: true });
      }
    },
  );

  it.each(["file", "link"])("rejects an existing %s before any session read", async (kind) => {
    const client = vi.spyOn(ClientFactory.prototype, "client").mockImplementation(() => {
      throw new Error("Unexpected session access");
    });
    const target = `.watch-test-${randomUUID()}`;
    const output = kind === "file" ? target : `.watch-test-${randomUUID()}`;
    try {
      await writeFile(target, "keep", { flag: "wx" });
      if (kind === "link") await symlink(target, output);
      expect(await dispatch(args(output), { stderr: vi.fn() })).toBe(ExitCode.USAGE);
      expect(await readFile(target, "utf8")).toBe("keep");
      expect(client).not.toHaveBeenCalled();
    } finally {
      await rm(output, { force: true });
      if (output !== target) await rm(target, { force: true });
    }
  });

  it("names the report command when the local session is missing", async () => {
    const credentials = vi.fn().mockRejectedValue(new Error("No fixture credentials"));
    vi.spyOn(ClientFactory.prototype, "client").mockReturnValue({ config: { credentials } } as never);
    const stderr = vi.fn();
    expect(await dispatch(args(`.watch-test-${randomUUID()}`), { stderr, env: {} })).toBe(ExitCode.FAILED);
    expect(stderr).toHaveBeenCalledWith(
      "AWS_CREDENTIALS_MISSING: post-quantum: this session has no AWS credentials\nNext:\n  warden help post-quantum\n",
    );
    expect(credentials).toHaveBeenCalledOnce();
  });
});

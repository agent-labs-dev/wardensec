import { expect, it, vi } from "vitest";

it("defaults a zero-size terminal to 100 columns and 24 rows and prints the community label before dispatch", async () => {
  const stderr = vi.fn();
  const dispatch = vi.fn(async (_argv: string[], _deps: { stdoutColumns(): number; stdoutRows(): number }) => 0);
  const exit = vi.fn();
  vi.stubGlobal(
    "process",
    Object.create(process, {
      stdout: { value: Object.create(process.stdout, { columns: { value: 0 }, rows: { value: 0 } }) },
      argv: { value: ["node", "main.js", "setup", "status"] },
      once: { value: vi.fn() },
      on: { value: vi.fn() },
    }),
  );
  vi.doMock("../awslite/build-kind.js", () => ({ BUILD_KIND: "community" }));
  vi.doMock("../obs/boot.js", () => ({}));
  vi.doMock("../obs/stdio-guard.js", async (importOriginal) => ({
    ...(await importOriginal<typeof import("../obs/stdio-guard.js")>()),
    ownStderr: stderr,
  }));
  vi.doMock("./dispatch.js", () => ({ releaseSetupCommand: dispatch, reportCrash: vi.fn() }));
  vi.doMock("./exit.js", () => ({ exitWhenWritten: exit }));
  try {
    await import("./main.js");
    // The production entry gives setup answers the machine's resolvers for the DNS-elsewhere port 53 check.
    expect(dispatch).toHaveBeenCalledWith(
      ["setup", "status"],
      expect.objectContaining({ delegationDns: expect.objectContaining({ resolvers: expect.any(Array) }) }),
    );
    expect(dispatch.mock.calls[0]?.[1].stdoutColumns()).toBe(100);
    expect(dispatch.mock.calls[0]?.[1].stdoutRows()).toBe(24);
    expect(stderr.mock.calls).toEqual([["Warden community\n"]]);
    expect(stderr).toHaveBeenCalledBefore(dispatch);
    expect(exit).toHaveBeenCalledWith(0, expect.anything());
  } finally {
    vi.unstubAllGlobals();
    vi.doUnmock("../awslite/build-kind.js");
    vi.doUnmock("../obs/boot.js");
    vi.doUnmock("../obs/stdio-guard.js");
    vi.doUnmock("./dispatch.js");
    vi.doUnmock("./exit.js");
  }
});

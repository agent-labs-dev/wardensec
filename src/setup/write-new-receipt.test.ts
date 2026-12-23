import { closeSync, constants, openSync, writeFileSync } from "node:fs";
import { expect, it, vi } from "vitest";
import { writeNewReceipt } from "./write-new-receipt.js";

vi.mock("node:fs", async (importOriginal) => ({
  ...(await importOriginal<typeof import("node:fs")>()),
  openSync: vi.fn(() => 42),
  writeFileSync: vi.fn(),
  closeSync: vi.fn(),
}));

it("opens a private receipt for exclusive, synchronous creation", () => {
  writeNewReceipt("receipt", "approved\n");

  expect(openSync).toHaveBeenCalledWith(
    "receipt",
    constants.O_SYNC | constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
    0o600,
  );
  expect(writeFileSync).toHaveBeenCalledWith(42, "approved\n", "utf8");
  expect(closeSync).toHaveBeenCalledWith(42);
});

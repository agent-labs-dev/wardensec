import { describe, expect, it } from "vitest";
import { drawInstallId, INSTALL_ID_LENGTH, INSTALL_ID_PATTERN } from "./install-id.js";

describe("the install's id", () => {
  it("is eight characters of a-z and 2-7", () => {
    for (let i = 0; i < 200; i += 1) expect(drawInstallId()).toMatch(INSTALL_ID_PATTERN);
    expect(INSTALL_ID_LENGTH).toBe(8);
  });

  it("maps each random byte onto the alphabet, every character equally", () => {
    expect(drawInstallId(() => new Uint8Array([0, 1, 25, 26, 31, 32, 255, 224]))).toBe("abz27a7a");
    // 32 divides 256, so a byte and the byte 32 above it draw the same character.
    expect(drawInstallId(() => new Uint8Array(8).fill(3))).toBe(drawInstallId(() => new Uint8Array(8).fill(35)));
  });

  it("refuses a random source that gives the wrong number of bytes", () => {
    expect(() => drawInstallId(() => new Uint8Array(7))).toThrow(/8 random bytes/);
  });
});

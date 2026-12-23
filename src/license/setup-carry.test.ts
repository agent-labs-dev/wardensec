import { expect, it } from "vitest";
import { openSetupLicense, sealSetupLicense } from "./setup-carry.js";

it("authenticates the setup words, the hub commitment and the encrypted licence", () => {
  const token = "WDL1.fixture.payload";
  const code = "A".repeat(26);
  const commitment = "b".repeat(64);
  const sealed = sealSetupLicense(token, code, commitment);
  expect(sealed.includes(token)).toBe(false);
  expect(openSetupLicense(sealed, code, commitment)).toBe(token);
  expect(openSetupLicense(sealed, "B".repeat(26), commitment)).toBeNull();
  expect(openSetupLicense(sealed, code, "c".repeat(64))).toBeNull();
  const changed = Buffer.from(sealed);
  changed.set([255 - (changed[changed.length - 1] ?? 0)], changed.length - 1);
  expect(openSetupLicense(changed, code, commitment)).toBeNull();
  expect(openSetupLicense(sealed.subarray(0, 20), code, commitment)).toBeNull();
});

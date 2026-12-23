import { describe, expect, it } from "vitest";
import { STACK_NAMES } from "../install/contract.js";
import { sha256Hex } from "../model/primitives.js";
import { readRecordedBindings, verifyBindingParameters } from "./go-bindings.js";

const bindings = {
  InstallerMfaWindow: "900",
  S3PrefixListId: "pl-01234567",
  ZoneA: "use1-az1",
  ZoneB: "use1-az2",
};
const receipts = Object.fromEntries(
  Object.entries(bindings).map(([k, v]) => [k, { noEcho: true, sha256: sha256Hex(v) }]),
);

describe("the whole walk's regional and installer settings", () => {
  it("requires explicit bindings when resuming an older approval", () => {
    expect(() => readRecordedBindings([], true)).toThrow("approved S3PrefixListId");
    const withoutZones = Object.entries(bindings)
      .filter(([name]) => !name.startsWith("Zone"))
      .map(([label, value]) => ({ label, value }));
    expect(() => readRecordedBindings(withoutZones, true)).toThrow("approved ZoneA");
    expect(readRecordedBindings(withoutZones, false)).toEqual({
      InstallerMfaWindow: "900",
      S3PrefixListId: "pl-01234567",
    });
  });

  it.each([
    [STACK_NAMES.base, "InstallerMfaWindow", "901"],
    [STACK_NAMES.gate, "S3PrefixListId", "pl-01234568"],
    [STACK_NAMES.runtime, "ZoneB", "use1-az3"],
  ])("only trusts a %s receipt if its %s matches the approval", (stack, name, previous) => {
    expect(() => verifyBindingParameters(bindings, stack, bindings, receipts)).not.toThrow();
    for (const wrong of [undefined, { noEcho: true, sha256: sha256Hex(previous) }]) {
      expect(() => verifyBindingParameters(bindings, stack, bindings, { ...receipts, [name]: wrong })).toThrow(
        `approved ${name}`,
      );
    }
  });
});

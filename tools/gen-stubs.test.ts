import { describe, expect, it } from "vitest";
import * as coverage from "./gen-coverage-map.js";

// Every gen-* tool is implemented and has its own suite. gen-coverage-map is the technique map generator: it never
// throws NotImplemented, and its own suite (tools/gen-coverage-map.test.ts) holds what it renders.
describe("tools/gen-* skeletons", () => {
  it("has no stub left: gen-coverage-map renders the technique map and finds the checked-in files current", async () => {
    expect(coverage.SECTION).toBe("intelligence 3.22");
    await expect(coverage.main([])).resolves.toBe(0);
  });
});

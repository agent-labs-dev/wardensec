import { expect, it } from "vitest";
import { sweep } from "../../redact/redact.js";
import { sweepClass } from "./render.js";

it("names in the log each class the sweep counts, the authorization header included", () => {
  const { counts } = sweep("Authorization: Bearer abcdef.ghijkl.mnop from ops@example.com");
  expect(Object.keys(counts).map(sweepClass)).toEqual(["authorization", "email"]);
  expect(sweepClass("estate text")).toBe("other");
});

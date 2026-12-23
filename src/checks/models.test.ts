import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ModelsLock } from "../model/config.js";
import { RELEASE_MODELS_LOCK } from "./models.js";

// The checks function's zip carries the release's lock compiled in; it must be the lock this tree ships.
describe("the checks function's copy of models.lock", () => {
  it("is models.lock, and a lock the schema accepts", () => {
    const shipped: unknown = JSON.parse(readFileSync(new URL("../../models.lock", import.meta.url), "utf8"));
    expect(RELEASE_MODELS_LOCK).toEqual(shipped);
    expect(ModelsLock.parse(RELEASE_MODELS_LOCK)).toEqual(shipped);
  });
});

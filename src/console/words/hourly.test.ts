import { describe, expect, it } from "vitest";
import { RunState } from "../../model/manifest.js";
import { STOPPED_RUN_STATE } from "../../render/dashboard-types.js";
import { STATE_WORD } from "./hourly.js";

describe("the change check words", () => {
  it("name every run state a change check can end in, and nothing else", () => {
    expect(Object.keys(STATE_WORD).sort()).toEqual([...RunState.options, STOPPED_RUN_STATE].sort());
  });
});

import { describe, expect, it } from "vitest";
import type { RequestContext } from "../types.js";
import { signedCeilings } from "./read.js";

// The Overview's spend caps and the Agents page read one source: the signed agents.budget keys over the release
// defaults, so the two pages never name different caps.
const ctx = (policy: Record<string, number> | null): RequestContext =>
  ({
    deps: {
      log: { debug: () => undefined },
      ...(policy === null ? {} : { authority: { fold: () => Promise.resolve({ policy }) } }),
    },
  }) as unknown as RequestContext;

describe("signedCeilings", () => {
  it("names the release defaults where nothing is signed or no fold is wired", async () => {
    for (const c of [await signedCeilings(ctx(null)), await signedCeilings(ctx({}))]) {
      expect(c.day_usd).toBe(15);
      expect(c.normal.run_usd).toBe(0.75);
    }
  });

  it("follows a signed day budget, in cents", async () => {
    expect((await signedCeilings(ctx({ "agents.budget.day_usd": 2000 }))).day_usd).toBe(20);
  });
});

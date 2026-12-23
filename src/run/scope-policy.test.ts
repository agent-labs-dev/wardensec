import { describe, expect, it } from "vitest";
import { PolicyFile } from "../model/config.js";
import {
  accountWatched,
  clusterWatched,
  regionWatched,
  type ScopeNarrowing,
  scopeOf,
  WATCH_ALL,
} from "./scope-policy.js";

// The signed scope narrows where the scanner reads, never Warden's own places.

const HUB = "111122223333";
const SPOKE = "444455556666";

function scope(over: Record<string, unknown>): ScopeNarrowing {
  return scopeOf(PolicyFile.parse({ scope: over }));
}

describe("the signed watch scope", () => {
  it("reads everything by default", () => {
    expect(accountWatched(WATCH_ALL, SPOKE, HUB)).toBe(true);
    expect(regionWatched(WATCH_ALL, "ap-south-1")).toBe(true);
    expect(clusterWatched(WATCH_ALL, { account: SPOKE, region: "eu-west-1", name: "c", resident: false })).toBe(true);
  });

  it("narrows accounts both ways and never leaves out the hub", () => {
    const only = scope({ accounts: { mode: "only", accounts: [SPOKE] } });
    expect(accountWatched(only, SPOKE, HUB)).toBe(true);
    expect(accountWatched(only, "999999999999", HUB)).toBe(false);
    expect(accountWatched(only, HUB, HUB)).toBe(true);
    const except = scope({ accounts: { mode: "except", accounts: [SPOKE] } });
    expect(accountWatched(except, SPOKE, HUB)).toBe(false);
    expect(accountWatched(except, "999999999999", HUB)).toBe(true);
  });

  it("narrows regions and never leaves out the global services' region", () => {
    const only = scope({ regions: { mode: "only", regions: ["eu-west-1"] } });
    expect(regionWatched(only, "eu-west-1")).toBe(true);
    expect(regionWatched(only, "ap-south-1")).toBe(false);
    expect(regionWatched(only, "us-east-1")).toBe(true);
  });

  it("narrows clusters by ARN and never leaves out the cluster Warden runs in", () => {
    const arn = `arn:aws:eks:eu-west-1:${SPOKE}:cluster/payments`;
    const except = scope({ clusters: { mode: "except", clusters: [arn] } });
    expect(clusterWatched(except, { account: SPOKE, region: "eu-west-1", name: "payments", resident: false })).toBe(
      false,
    );
    expect(clusterWatched(except, { account: SPOKE, region: "eu-west-1", name: "web", resident: false })).toBe(true);
    const only = scope({ clusters: { mode: "only", clusters: [arn] } });
    expect(clusterWatched(only, { account: HUB, region: "us-west-2", name: "home", resident: true })).toBe(true);
    expect(clusterWatched(only, { account: HUB, region: "us-west-2", name: "other", resident: false })).toBe(false);
  });
});

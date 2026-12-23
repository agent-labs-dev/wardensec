import { describe, expect, it } from "vitest";
import { ACCOUNT, CLUSTER, receipt } from "./__fixtures__/samples.js";
import { CollectorReceipt, EXPECTED_SKIP, expectedSkip, PHASE1_COLLECTORS, receiptScopeKey } from "./receipt.js";

describe("CollectorReceipt", () => {
  it("parses an OK receipt and a reasoned PARTIAL receipt", () => {
    expect(CollectorReceipt.parse(receipt())).toEqual(receipt());
    const partial = { ...receipt(), status: "PARTIAL", reason: "Throttled", next_token_exhausted: false };
    expect(CollectorReceipt.safeParse(partial).success).toBe(true);
    const k8s = { ...receipt(), collector: "k8s", region: undefined, cluster: CLUSTER };
    expect(CollectorReceipt.safeParse(k8s).success).toBe(true);
  });

  it("names all thirty-one planned collectors across core, inventory, exposure and vulnerability surfaces", () => {
    expect(PHASE1_COLLECTORS).toHaveLength(31);
  });

  it("rejects an OK receipt that carries a reason or unfinished pagination", () => {
    expect(CollectorReceipt.safeParse({ ...receipt(), reason: "Throttled" }).success).toBe(false);
    expect(CollectorReceipt.safeParse({ ...receipt(), next_token_exhausted: false }).success).toBe(false);
  });

  it("rejects a non-OK receipt without a reason", () => {
    expect(CollectorReceipt.safeParse({ ...receipt(), status: "FAILED" }).success).toBe(false);
    expect(CollectorReceipt.safeParse({ ...receipt(), status: "SUSPECT_ZERO" }).success).toBe(false);
  });

  it("requires exactly one of region or cluster", () => {
    expect(CollectorReceipt.safeParse({ ...receipt(), cluster: CLUSTER }).success).toBe(false);
    expect(CollectorReceipt.safeParse({ ...receipt(), region: undefined }).success).toBe(false);
  });

  it("counts errors instead of quoting them", () => {
    const withMessage = { ...receipt(), errors: [{ api: "iam:ListUsers", code: "Throttling", message: "slow down" }] };
    expect(CollectorReceipt.safeParse(withMessage).success).toBe(false);
    expect(receiptScopeKey({ account: ACCOUNT, region: "global" })).toBe(`${ACCOUNT}/global`);
    expect(receiptScopeKey({ account: ACCOUNT, cluster: CLUSTER })).toBe(`${ACCOUNT}/${CLUSTER}`);
  });
});

describe("expectedSkip", () => {
  it("is exactly the three skips the install's shape guarantees, and never a skip-shaped failure", () => {
    // ByProfile: a `log` run's decision, in git, not to dial a collector — the install's shape.
    expect([...EXPECTED_SKIP].sort()).toEqual(["ByPolicy", "ByProfile", "NoOrganization"]);
    expect(expectedSkip({ status: "SKIPPED", reason: "ByProfile" })).toBe(true);
    // a cluster nobody reads from inside is a coverage fact, not a shape of the install. It stays out of
    // this set so it reaches the board; `NotResident` left it with the decision it encoded.
    expect(expectedSkip({ status: "SKIPPED", reason: "NoInClusterReader" })).toBe(false);
    expect(expectedSkip({ status: "SKIPPED", reason: "NotResident" })).toBe(false);
    expect(expectedSkip({ status: "SKIPPED", reason: "ByPolicy" })).toBe(true);
    expect(expectedSkip({ status: "SKIPPED", reason: "NoOrganization" })).toBe(true);
    expect(expectedSkip({ status: "PARTIAL", reason: "ByPolicy" })).toBe(false);
    expect(expectedSkip({ status: "FAILED", reason: "AccessDenied" })).toBe(false);
    expect(expectedSkip({ status: "OK" })).toBe(false);
  });

  it("a declared gap may name the region its unread subject lives in", () => {
    const gap = {
      code: "TrailBucketRegionUnconfigured",
      subject: "trail_bucket",
      counted: 1,
      total: 1,
      members_hash: "a".repeat(64),
      members: ["b".repeat(32)],
      region: "eu-west-1",
    };
    expect(CollectorReceipt.parse({ ...receipt(), declared: [gap] }).declared?.[0]?.region).toBe("eu-west-1");
    expect(CollectorReceipt.safeParse({ ...receipt(), declared: [{ ...gap, region: "global" }] }).success).toBe(false);
  });
});

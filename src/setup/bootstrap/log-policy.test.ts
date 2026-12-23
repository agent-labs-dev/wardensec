import { describe, expect, it } from "vitest";
import { recordingAws } from "../__fixtures__/verified.js";
import { logPolicyRefusal } from "../log-policy.js";

describe("administrator log policy quota", () => {
  const region = "us-east-1";
  const own = "wardensec-log-delivery";
  const existing = Array.from({ length: 10 }, (_, i) => ({ policyName: `existing-${i}` }));
  it("counts all pages, refuses a full Region and preserves foreign policies", async () => {
    const api = recordingAws({
      "logs:DescribeResourcePolicies": (input) => {
        expect(input.policyScope).toBe("ACCOUNT");
        return input.nextToken
          ? { resourcePolicies: existing.slice(5) }
          : { resourcePolicies: existing.slice(0, 5), nextToken: "more" };
      },
    });
    expect(await logPolicyRefusal(api, region, false)).toContain("10 account log policy slots");
    const collision = recordingAws({
      "logs:DescribeResourcePolicies": () => ({ resourcePolicies: [...existing.slice(0, 9), { policyName: own }] }),
    });
    expect(await logPolicyRefusal(collision, region, false)).toContain("another stack or administrator");
    expect(await logPolicyRefusal(collision, region, true)).toBeNull();
  });
  it("admits the last free slot and refuses an unread or missing owned policy", async () => {
    const api = recordingAws({ "logs:DescribeResourcePolicies": () => ({ resourcePolicies: existing.slice(0, 9) }) });
    expect(await logPolicyRefusal(api, region, false)).toBeNull();
    expect(await logPolicyRefusal(api, region, true)).toContain("missing");
    expect(await logPolicyRefusal(recordingAws({}), region, false)).toContain("logs:DescribeResourcePolicies");
  });
});

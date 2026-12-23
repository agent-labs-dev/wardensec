import { describe, expect, it } from "vitest";
import { recordingAws } from "./__fixtures__/verified.js";
import { verifiedMetricGroup } from "./metric-filter-groups.js";

const account = "000000000000";
const region = "us-east-1";
const group = "/trail/approved";
const arn = `arn:aws:logs:${region}:${account}:log-group:${group}:*`;

describe("physical metric-filter targets", () => {
  it("verifies the selected name and account ARN", async () => {
    const api = recordingAws({
      "logs:DescribeLogGroups": (input) => {
        expect(input).toMatchObject({ logGroupNamePrefix: group });
        return { logGroups: [{ logGroupName: group, arn }] };
      },
    });
    expect(await verifiedMetricGroup(api, account, region, group)).toBe(arn);
  });
  it("refuses missing, similarly named, foreign and unreadable groups", async () => {
    for (const answer of [
      [],
      [{ logGroupName: group + "-other", arn }],
      [{ logGroupName: group, arn: arn.replace(account, "111111111111") }],
      null,
    ]) {
      const api = recordingAws({
        "logs:DescribeLogGroups": () => {
          if (answer === null) throw new Error("denied");
          return { logGroups: answer };
        },
      });
      await expect(verifiedMetricGroup(api, account, region, group)).rejects.toThrow(
        `Setup could not verify log group ${group} with logs:DescribeLogGroups.`,
      );
    }
  });
});

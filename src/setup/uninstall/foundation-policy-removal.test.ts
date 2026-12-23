import { describe, expect, it } from "vitest";
import type { SignedClient } from "../../install/retained.js";
import { checkFoundationPolicies } from "../../install/stack-removal.js";
import { recordingAws } from "../__fixtures__/verified.js";

const scope = { account: "000000000000", region: "us-east-1", partition: "aws", install: "abcd2345" };
const bus = "arn:aws:events:us-east-1:000000000000:event-bus/wardensec-trail";
const stack = "arn:aws:cloudformation:us-east-1:000000000000:stack/wardensec-boundaries/fixture";

function verify(sids: string[], name = "wardensec-log-delivery") {
  const aws = recordingAws({
    "cloudformation:ListStackResources": (input) => {
      expect(input.StackName).toBe(stack);
      return {
        StackResourceSummaries: [
          {
            ResourceType: "AWS::Events::EventBus",
            LogicalResourceId: "TrailBus",
            PhysicalResourceId: "wardensec-trail",
          },
          { ResourceType: "AWS::Logs::ResourcePolicy", LogicalResourceId: "DeliveryPolicy", PhysicalResourceId: name },
        ],
      };
    },
  });
  const signed = (async () => ({
    call: (op: string, input: { Name: string }) => {
      expect([op, input.Name]).toEqual(["DescribeEventBus", "wardensec-trail"]);
      return Promise.resolve({
        value: { Arn: bus, Policy: JSON.stringify({ Statement: sids.map((Sid) => ({ Sid })) }) },
      });
    },
  })) as unknown as SignedClient;
  return checkFoundationPolicies(aws, signed, scope, stack);
}

describe("the administrator's policy removal", () => {
  it("accepts only the recorded named policy and the installation statement", async () => {
    await expect(verify(["WardensecTrailForwardabcd2345", "WardensecTrailDenyabcd2345"])).resolves.toBeUndefined();
    await expect(verify(["WardensecTrailForwardabcd2345", "AnotherProducer"])).rejects.toThrow(
      "outside this installation",
    );
    await expect(verify([], "customer-delivery")).rejects.toThrow("unverified log policy");
  });
});

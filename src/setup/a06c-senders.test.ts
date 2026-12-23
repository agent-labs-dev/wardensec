import { describe, expect, it } from "vitest";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { AwsCallError } from "../install/aws-call.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { applyBootstrapStackChange } from "./a06c.js";
import type { LocalStackOps } from "./gate-client.js";

// A06c's sends through its stack ops: a reply lost after AWS accepted is read back, never resent.

const REGION = "eu-central-1";
const STACK = "wardensec-gate";
const STACK_ID = `arn:aws:cloudformation:${REGION}:111122223333:stack/${STACK}/00000000-0000-4000-8000-000000000001`;
const SET = { AuthorityBucket: "wardensec-authority-111122223333-abcd2345-g01" };
const lost = (action: string) => new AwsCallError("cloudformation", action, "ServiceUnavailable", 503);

function world(lose: ReadonlySet<string>) {
  const window = new WindowWorld();
  window.stack(REGION, STACK, "CREATE_COMPLETE");
  const sends: string[] = [];
  let executed = false;
  let name = "";
  const changeSetId = () =>
    `arn:aws:cloudformation:${REGION}:111122223333:changeSet/${name}/00000000-0000-4000-8000-000000000002`;
  const ops: LocalStackOps = {
    residual: "test",
    window: window.port(),
    createChangeSet: (input) => {
      sends.push("CreateChangeSet");
      name = input.ChangeSetName as string;
      if (lose.has("CreateChangeSet")) return Promise.reject(lost("CreateChangeSet"));
      return Promise.resolve({ id: changeSetId(), stackId: STACK_ID });
    },
    executeChangeSet: (input) => {
      sends.push("ExecuteChangeSet");
      executed = true;
      window.op(REGION, STACK, input.clientToken);
      if (lose.has("ExecuteChangeSet")) return Promise.reject(lost("ExecuteChangeSet"));
      return Promise.resolve();
    },
    deleteChangeSet: () => {
      sends.push("DeleteChangeSet");
      return Promise.resolve();
    },
  };
  const aws = recordingAws({
    "cloudformation:DescribeChangeSet": (input) => ({
      ChangeSetName: name,
      ChangeSetId: changeSetId(),
      StackId: STACK_ID,
      StackName: STACK,
      Status: "CREATE_COMPLETE",
      Changes: [
        {
          Type: "Resource",
          ResourceChange: {
            Action: "Modify",
            LogicalResourceId: "Gate",
            ResourceType: "AWS::Lambda::Function",
            Replacement: "False",
          },
        },
      ],
      ...(typeof input.ChangeSetName === "string" && input.ChangeSetName.startsWith("arn:") ? {} : {}),
    }),
    "cloudformation:DescribeStacks": () => ({
      Stacks: [
        {
          StackStatus: "CREATE_COMPLETE",
          Parameters: Object.entries(executed ? SET : { AuthorityBucket: "" }).map(
            ([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }),
          ),
          Outputs: [],
        },
      ],
    }),
  });
  const apply = () =>
    applyBootstrapStackChange(
      { aws, sleep: () => Promise.resolve(), pollMs: 1 },
      {
        url: "https://example.invalid/template.yaml",
        region: REGION,
        issue: () => Promise.resolve(ops),
      },
      "a06",
      { AuthorityBucket: "" },
      SET,
      () => Promise.resolve(true),
      { stack: STACK, type: "CREATE" },
    );
  return { apply, sends };
}

describe("a06c's guarded sends", () => {
  it.each([["CreateChangeSet"], ["ExecuteChangeSet"], []] as const)(
    "finishes done with each send once, losing the %s reply after acceptance",
    async (...lostActions) => {
      const { apply, sends } = world(new Set(lostActions));
      await expect(apply()).resolves.toBe("done");
      expect(sends).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    },
  );
});

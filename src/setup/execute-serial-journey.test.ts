import { describe, expect, it } from "vitest";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { regionalWindow } from "../install/__fixtures__/regional-window.js";
import { ACCOUNT, fakeAws, hubAct, memoryJournal, rowSaying } from "./__fixtures__/acts.js";
import { executeAct, preparePlan } from "./execute.js";
import type { LocalStackOps } from "./gate-client.js";
import { SetupHeldSession } from "./held-session.js";
import { HELD_PLAN } from "./plan.js";

// A07's template declares no InstallId, so its execute marker can only carry the exact stack ARN when the
// install identity comes from the approved scope, not from the plan's parameters. Both A07 (no parameter)
// and A08 (parameter present) run their actual dispatch path through a real serial journal here.

const REGION = "eu-central-1";
const INSTALL = "abcd2345";
const T0 = Date.parse("2026-09-12T10:00:00.000Z");
const idFor = (stack: string, stackRegion: string = REGION) =>
  `arn:aws:cloudformation:${stackRegion}:${ACCOUNT}:stack/${stack}/00000000-0000-4000-8000-000000000001`;
const changeSetFor = () =>
  `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/wardensec-test/00000000-0000-4000-8000-000000000002`;

async function dispatch(
  actId: "A07" | "A08" | "A18",
  stackName: string,
  region: string,
  parameters: Record<string, string>,
  failedWatch?: { status: string; proof: string },
) {
  const world = new WindowWorld(ACCOUNT);
  world.stack(region, stackName, "CREATE_COMPLETE");
  const serial = await regionalWindow(world, INSTALL, REGION);
  const stackId = idFor(stackName, region);
  const seenMarkers: ReturnType<typeof serial.markers> = [];
  let dispatched = "";
  const ops: LocalStackOps = {
    residual: "test",
    window: serial.window,
    createChangeSet: (input, inputRegion) =>
      serial.send(inputRegion, "CreateChangeSet", { ...input, RoleARN: serial.roleArn }, () =>
        Promise.resolve({ id: changeSetFor(), stackId }),
      ),
    executeChangeSet: (input) => {
      seenMarkers.push(...serial.markers());
      return serial.send(
        input.region,
        "ExecuteChangeSet",
        { StackName: input.stackId, ChangeSetName: input.changeSetId, ClientRequestToken: input.clientToken },
        () => {
          dispatched = input.clientToken;
          if (failedWatch) world.stack(region, stackName, failedWatch.status);
          world.op(region, stackName, input.clientToken);
          return Promise.resolve();
        },
      );
    },
    deleteChangeSet: () => Promise.resolve(),
  };
  const act = hubAct({
    id: actId,
    stack: {
      name: stackName,
      templateFile: "wardensec-hub.yaml",
      region,
      account: ACCOUNT,
      capabilities: ["CAPABILITY_IAM"],
    },
  });
  let stackReads = 0;
  const aws = fakeAws((action, input) => {
    if (action === "GetTemplateSummary")
      return {
        Parameters: Object.keys(parameters).map((ParameterKey) => ({ ParameterKey })),
        ResourceTypes: ["AWS::Lambda::Function"],
        Capabilities: ["CAPABILITY_IAM"],
        DeclaredTransforms: [],
      };
    if (action === "DescribeStacks") {
      if (failedWatch && dispatched) throw new Error("watch interrupted");
      stackReads++;
      if (stackReads === 1) throw Object.assign(new Error("not found"), { name: "ValidationError" });
      return {
        Stacks: [
          {
            StackId: stackId,
            StackStatus: "CREATE_COMPLETE",
            CreationTime: new Date(T0),
            Parameters: Object.entries(parameters).map(([ParameterKey, ParameterValue]) => ({
              ParameterKey,
              ParameterValue,
            })),
            Tags: [],
          },
        ],
      };
    }
    if (action === "DescribeChangeSet")
      return {
        ChangeSetName: input.ChangeSetName,
        ChangeSetId: changeSetFor(),
        StackId: stackId,
        StackName: stackName,
        Status: "CREATE_COMPLETE",
        ExecutionStatus: "AVAILABLE",
        Changes: act.disclosure.changes.map((change) => ({
          Type: "Resource",
          ResourceChange: {
            Action: change.action,
            LogicalResourceId: change.logicalId,
            ResourceType: change.type,
            Replacement: change.replacement ? "Conditional" : "False",
          },
        })),
      };
    if (action === "DescribeStackEvents") {
      if (!failedWatch) return { StackEvents: [] };
      const { proof, status } = failedWatch;
      if (proof === "denied" || input.NextToken) throw new Error("event read failed");
      const root = {
        StackId: stackId,
        PhysicalResourceId: proof === "wrong stack" ? idFor("replacement") : stackId,
        LogicalResourceId: stackName,
        ResourceType: "AWS::CloudFormation::Stack",
        ResourceStatus: status,
        ClientRequestToken: dispatched,
      };
      return {
        StackEvents: proof === "foreign" ? [{ ...root, ClientRequestToken: "other" }, root] : [root],
        ...(proof === "lost page" ? { NextToken: "next" } : {}),
      };
    }
    throw new Error(`unscripted ${action}`);
  });
  const journal = memoryJournal();
  const caller = aws.aws;
  let tick = T0;
  const now = () => {
    tick += 1000;
    return new Date(tick);
  };
  const made = await preparePlan(
    {
      aws: caller,
      journal: journal.journal,
      now,
      sleep: () => Promise.resolve(),
      verify: rowSaying("done"),
      out: () => undefined,
    },
    {
      act,
      parameters,
      templateUrl: "https://wardensec-release.s3.eu-central-1.amazonaws.com/sha256/t.yaml",
      templateSha256: "b".repeat(64) as never,
      deployWindow: HELD_PLAN,
      installId: INSTALL,
    },
  );
  if (!("prepared" in made)) throw new Error(`prepare refused: ${JSON.stringify(made)}`);
  const out: string[] = [];
  const result = await executeAct(
    {
      aws: caller,
      journal: journal.journal,
      now,
      sleep: () => Promise.resolve(),
      verify: rowSaying("done"),
      out: (line) => out.push(line),
      sessionEndMs: T0 + 8 * 3_600_000,
      ...(actId === "A18"
        ? { heldSession: new SetupHeldSession("a".repeat(64), INSTALL, () => world.nowMs, world.nowMs + 3_600_000) }
        : {}),
      stackOps: ops,
      installId: INSTALL,
    },
    made.prepared,
    { approvedPlanSha256: made.prepared.planSha256, approvedBy: "flags" },
  );
  return { result, out, seenMarkers, serial };
}

describe("A07/A08 dispatch through a real V2 serial journal", () => {
  it.each([
    ["CREATE_FAILED", "ours", true],
    ["UPDATE_FAILED", "ours", true],
    ["UPDATE_ROLLBACK_COMPLETE", "ours", true],
    ["UPDATE_ROLLBACK_FAILED", "ours", true],
    ["ROLLBACK_COMPLETE", "ours", true],
    ["ROLLBACK_FAILED", "ours", true],
    ["ROLLBACK_IN_PROGRESS", "ours", false],
    ["CREATE_FAILED", "foreign", false],
    ["CREATE_FAILED", "wrong stack", false],
    ["CREATE_FAILED", "denied", false],
    ["CREATE_FAILED", "lost page", false],
  ] as const)("rechecks interrupted install watches before closing (%s, %s)", async (status, proof, released) => {
    const run = await dispatch(
      "A07",
      "wardensec-hub-global",
      "us-east-1",
      {
        EdgeZoneIds: "Z1",
        HubRegion: REGION,
        PagerEndpoint: "a@b.c",
      },
      { status, proof },
    );
    expect(run.result.state).not.toBe("done");
    expect(run.seenMarkers.length).toBeGreaterThan(0);
    expect((await run.serial.journal.read())?.state.phase === "released").toBe(released);
  });

  it("an A18 door act cannot carry a setup lease into the next step", async () => {
    const run = await dispatch("A18", "wardensec-hub", REGION, { InstallId: INSTALL });
    expect(run.result.state).toBe("done");
    expect((await run.serial.journal.read())?.state.phase).toBe("released");
    expect(run.serial.markers()).toHaveLength(0);
  });

  it("A07 executes with the scope's install identity, though its template declares no InstallId", async () => {
    const run = await dispatch("A07", "wardensec-hub-global", "us-east-1", {
      EdgeZoneIds: "Z1",
      HubRegion: REGION,
      PagerEndpoint: "a@b.c",
    });
    expect(run.result).toMatchObject({ state: "done" });
    expect(run.seenMarkers).toContainEqual(
      expect.objectContaining({
        stack: "wardensec-hub-global",
        exact: { stackId: idFor("wardensec-hub-global", "us-east-1"), owner: INSTALL },
      }),
    );
    expect((await run.serial.journal.read())?.state.phase).toBe("released");
  });

  it("A08 executes with its declared InstallId through the same path", async () => {
    const run = await dispatch("A08", "wardensec-cluster", REGION, {
      InstallId: INSTALL,
      NodeRoleArn: "",
      ContainerInsights: "true",
      FunctionDestinationTopicArn: "",
      FunctionDestinationQueueUrl: "",
      EcsSecurityGroupId: "",
      EcsCapacityProviderArn: "",
      DefendClustersArns: "",
    });
    expect(run.result).toMatchObject({ state: "done" });
    expect(run.seenMarkers).toContainEqual(
      expect.objectContaining({
        stack: "wardensec-cluster",
        exact: { stackId: idFor("wardensec-cluster"), owner: INSTALL },
      }),
    );
    expect(await run.serial.journal.read().then((head) => head?.state.phase)).toBe("released");
  });
});

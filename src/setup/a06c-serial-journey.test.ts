import { describe, expect, it } from "vitest";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { regionalWindow } from "../install/__fixtures__/regional-window.js";
import { WindowJournalHold } from "../install/deploy-window.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { applyBootstrapStackChange, runA06c } from "./a06c.js";
import type { LocalStackOps } from "./gate-client.js";

// A06c/A11 on a fresh V2 install: the execute sends StackName as the stack ARN, so the serial journal's
// bindsStackRequest only accepts it when the operation marker carries that exact ARN. These journeys run the
// real serialJournalWindowPort (through regionalWindow's close writer), not a stub window: removing `exact`
// from the marker, or sending a different StackName, makes the claim throw and the act stop instead of "done".

const REGION = "eu-central-1";
const ACCOUNT = "111122223333";
const INSTALL = "abcd2345";
const STACK = "wardensec-gate";
const STACK_ID = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${STACK}/00000000-0000-4000-8000-000000000001`;
const BUCKET = "wardensec-authority-111122223333-abcd2345-g01";
const ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Node`;

const seenMarkers: { exact?: { owner: string; stackId: string }; stack: string }[] = [];

async function serialOps(
  world: WindowWorld,
  executed: { value: boolean; parameters: () => Record<string, string> },
  created: { parameters: readonly { ParameterKey: string; ParameterValue: string }[] },
  sendStackId?: string,
) {
  const serial = await regionalWindow(world, INSTALL, REGION);
  let name = "";
  const changeSetId = () =>
    `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/${name}/00000000-0000-4000-8000-000000000002`;
  const ops: LocalStackOps = {
    residual: "test",
    window: serial.window,
    createChangeSet: (input, region) => {
      name = input.ChangeSetName as string;
      created.parameters = (input.Parameters as { ParameterKey: string; ParameterValue: string }[] | undefined) ?? [];
      return serial.send(region, "CreateChangeSet", { ...input, RoleARN: serial.roleArn }, () =>
        Promise.resolve({ id: changeSetId(), stackId: STACK_ID }),
      );
    },
    executeChangeSet: (input) => {
      seenMarkers.push(...serial.markers().filter((marker): marker is NonNullable<typeof marker> => marker !== null));
      return serial.send(
        input.region,
        "ExecuteChangeSet",
        {
          StackName: sendStackId ?? input.stackId,
          ChangeSetName: input.changeSetId,
          ClientRequestToken: input.clientToken,
        },
        () => {
          executed.value = true;
          world.op(REGION, STACK, input.clientToken);
          return Promise.resolve();
        },
      );
    },
    deleteChangeSet: () => Promise.resolve(),
  };
  return { serial, ops, changeSetId, name: () => name };
}

function awsFor(
  executed: { value: boolean; parameters: () => Record<string, string> },
  changeSetId: () => string,
  name: () => string,
  created: { parameters: readonly { ParameterKey: string; ParameterValue: string }[] },
) {
  return recordingAws({
    "cloudformation:DescribeChangeSet": () => ({
      ChangeSetName: name(),
      ChangeSetId: changeSetId(),
      StackId: STACK_ID,
      StackName: STACK,
      Status: "CREATE_COMPLETE",
      ExecutionStatus: "AVAILABLE",
      Parameters: created.parameters.map(({ ParameterKey, ParameterValue }) => ({ ParameterKey, ParameterValue })),
      Changes: [
        {
          Type: "Resource",
          ResourceChange: {
            Action: "Modify",
            LogicalResourceId: "Gate",
            ResourceType: "AWS::Lambda::Function",
            Replacement: "False",
            Scope: ["Properties"],
            Details: [{ ChangeSource: "ParameterReference", CausingEntity: "AuthorityBucket" }],
          },
        },
      ],
    }),
    "cloudformation:DescribeStacks": (input) => ({
      Stacks: [
        {
          StackId: STACK_ID,
          StackStatus: "CREATE_COMPLETE",
          Parameters: Object.entries(input.StackName === "wardensec-hub" ? {} : executed.parameters()).map(
            ([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }),
          ),
          Outputs:
            input.StackName === "wardensec-hub" ? [{ OutputKey: "AuthorityBucketName", OutputValue: BUCKET }] : [],
        },
      ],
    }),
  });
}

describe("A06c/A11 through a real V2 serial journal", () => {
  it.each([
    ["a06c", "ecs", { AuthorityBucket: BUCKET }],
    ["a06c", "eks", { AuthorityBucket: BUCKET, NodeRoleArn: ROLE_ARN }],
    ["a11", "eks", { GateBootstrap: "no" }],
    ["a11e", "ecs", { GateBootstrap: "no" }],
  ] as const)("completes %s (%s) with the execute bound to the exact stack ARN", async (act, _hosting, set) => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, STACK, "CREATE_COMPLETE");
    const before: Record<string, string> = {
      InstallId: INSTALL,
      AuthorityBucket: "",
      NodeRoleArn: "",
      GateBootstrap: "yes",
    };
    const executed = {
      value: false,
      parameters: () => (executed.value ? { ...before, ...set } : before),
    };
    const created = { parameters: [] as readonly { ParameterKey: string; ParameterValue: string }[] };
    const { serial, ops, changeSetId, name } = await serialOps(world, executed, created);
    const aws = awsFor(executed, changeSetId, name, created);
    const mayHaveLeft: boolean[] = [];
    const result = await applyBootstrapStackChange(
      {
        aws,
        sleep: () => Promise.resolve(),
        pollMs: 1,
        onPrepared: (request) => queueMicrotask(() => void mayHaveLeft.push(!request.stop())),
      },
      {
        url: "https://example.invalid/template.yaml",
        region: REGION,
        issue: () => Promise.resolve(ops),
        verifyInputs: () => Promise.resolve({ stackId: STACK_ID }),
      },
      act,
      before,
      set,
      () => Promise.resolve(true),
    ).catch((error: unknown) => (error instanceof Error ? error.message : String(error)));
    expect(result).toBe("done");
    expect(executed.value).toBe(true);
    expect(mayHaveLeft).toEqual([true]);
    expect(seenMarkers.at(-1)).toMatchObject({ stack: STACK, exact: { stackId: STACK_ID, owner: INSTALL } });
    expect(serial.markers()).toEqual([]);
    expect((await serial.journal.read())?.state.phase).toBe("released");
  });

  it("sends no recovery execute once Ctrl-C has stopped it", async () => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, STACK, "CREATE_COMPLETE");
    const live = { InstallId: INSTALL, AuthorityBucket: "" };
    const executed = { value: false, parameters: () => live };
    const created = { parameters: [] as readonly { ParameterKey: string; ParameterValue: string }[] };
    const { ops, changeSetId, name } = await serialOps(world, executed, created);
    let unsent = false;
    const out = await runA06c({
      aws: awsFor(executed, changeSetId, name, created),
      gate: null,
      releaseSha256: "a".repeat(64),
      recovery: { ops, region: REGION, nonce: () => "testnonce123" },
      confirm: () => Promise.resolve(true),
      sleep: () => Promise.resolve(),
      pollMs: 1,
      onPrepared: (request) => {
        unsent = request.stop();
      },
    });
    expect(unsent).toBe(true);
    expect(executed.value).toBe(false);
    expect(out).toMatchObject({ state: "refused", steps: [] });
  });

  it("completes the A06c recovery execute bound to the exact stack ARN", async () => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, STACK, "CREATE_COMPLETE");
    const live: Record<string, string> = { InstallId: INSTALL, AuthorityBucket: "" };
    const executed = {
      value: false,
      parameters: () => (executed.value ? { ...live, AuthorityBucket: BUCKET } : live),
    };
    const created = { parameters: [] as readonly { ParameterKey: string; ParameterValue: string }[] };
    const { serial, ops, changeSetId, name } = await serialOps(world, executed, created);
    const aws = awsFor(executed, changeSetId, name, created);
    const out = await runA06c({
      aws,
      gate: null,
      releaseSha256: "a".repeat(64),
      recovery: { ops, region: REGION, nonce: () => "testnonce123" },
      confirm: () => Promise.resolve(true),
      sleep: () => Promise.resolve(),
      pollMs: 1,
    });
    expect(out.state).toBe("done");
    expect(executed.value).toBe(true);
    expect(seenMarkers.at(-1)).toMatchObject({ stack: STACK, exact: { stackId: STACK_ID, owner: INSTALL } });
    expect(serial.markers()).toEqual([]);
  });

  it("releases the window and stops cleanly when the send does not match its marker", async () => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, STACK, "CREATE_COMPLETE");
    const before: Record<string, string> = { InstallId: INSTALL, AuthorityBucket: "", NodeRoleArn: "" };
    const executed = { value: false, parameters: () => before };
    const created = { parameters: [] as readonly { ParameterKey: string; ParameterValue: string }[] };
    const otherId = STACK_ID.replace("000000000001", "000000000099");
    const { serial, ops, changeSetId, name } = await serialOps(world, executed, created, otherId);
    const aws = awsFor(executed, changeSetId, name, created);
    const result = await applyBootstrapStackChange(
      { aws, sleep: () => Promise.resolve(), pollMs: 1 },
      {
        url: "https://example.invalid/template.yaml",
        region: REGION,
        issue: () => Promise.resolve(ops),
        verifyInputs: () => Promise.resolve({ stackId: STACK_ID }),
      },
      "a06c",
      before,
      { AuthorityBucket: BUCKET },
      () => Promise.resolve(true),
    );
    expect(result).toContain("does not match its marker");
    expect(executed.value).toBe(false);
    // No stack write was sent, so the window closes and releases instead of stranding a live lease
    // for the retry to trip over.
    expect(serial.markers()).toEqual([]);
    expect((await serial.journal.read())?.state.phase).toBe("released");
  });

  it("refuses without executing when the install owner cannot be verified, on both A06c paths", async () => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, STACK, "CREATE_COMPLETE");
    const before: Record<string, string> = { AuthorityBucket: "", NodeRoleArn: "" };
    const executed = { value: false, parameters: () => before };
    const created = { parameters: [] as readonly { ParameterKey: string; ParameterValue: string }[] };
    const { ops, changeSetId, name } = await serialOps(world, executed, created);
    const serial2 = await Promise.resolve(ops.window);
    void serial2;
    const aws = awsFor(executed, changeSetId, name, created);
    const result = await applyBootstrapStackChange(
      { aws, sleep: () => Promise.resolve(), pollMs: 1 },
      {
        url: "https://example.invalid/template.yaml",
        region: REGION,
        issue: () => Promise.resolve(ops),
        verifyInputs: () => Promise.resolve({ stackId: STACK_ID }),
      },
      "a06c",
      before,
      { AuthorityBucket: BUCKET },
      () => Promise.resolve(true),
    );
    expect(result).toContain("InstallId could not be verified");
    expect(executed.value).toBe(false);

    const live: Record<string, string> = { AuthorityBucket: "" };
    const executed2 = {
      value: false,
      parameters: () => (executed2.value ? { ...live, AuthorityBucket: BUCKET } : live),
    };
    const created2 = { parameters: [] as readonly { ParameterKey: string; ParameterValue: string }[] };
    const ops2 = await serialOps(world, executed2, created2);
    const aws2 = awsFor(executed2, ops2.changeSetId, ops2.name, created2);
    const out = await runA06c({
      aws: aws2,
      gate: null,
      releaseSha256: "a".repeat(64),
      recovery: { ops: ops2.ops, region: REGION, nonce: () => "testnonce123" },
      confirm: () => Promise.resolve(true),
      sleep: () => Promise.resolve(),
      pollMs: 1,
    });
    expect(out.state).toBe("refused");
    expect(out.state === "refused" ? out.detail : "").toContain("InstallId could not be verified");
    expect(executed2.value).toBe(false);
  });

  it("refuses cleanly on the recovery path when the execute ARN does not match its marker", async () => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, STACK, "CREATE_COMPLETE");
    const live: Record<string, string> = { InstallId: INSTALL, AuthorityBucket: "" };
    const executed = {
      value: false,
      parameters: () => (executed.value ? { ...live, AuthorityBucket: BUCKET } : live),
    };
    const created = { parameters: [] as readonly { ParameterKey: string; ParameterValue: string }[] };
    const otherId = STACK_ID.replace("000000000001", "000000000099");
    const { serial, ops, changeSetId, name } = await serialOps(world, executed, created, otherId);
    const aws = awsFor(executed, changeSetId, name, created);
    const out = await runA06c({
      aws,
      gate: null,
      releaseSha256: "a".repeat(64),
      recovery: { ops, region: REGION, nonce: () => "testnonce123" },
      confirm: () => Promise.resolve(true),
      sleep: () => Promise.resolve(),
      pollMs: 1,
    });
    expect(out.state).toBe("refused");
    expect(out.state === "refused" ? out.detail : "").toContain("does not match its marker");
    expect(executed.value).toBe(false);
    expect(serial.markers()).toEqual([]);
    expect((await serial.journal.read())?.state.phase).toBe("released");
  });

  it("reports a proposal hold as the step stop, not a crash", async () => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, STACK, "CREATE_COMPLETE");
    const before: Record<string, string> = { InstallId: INSTALL, AuthorityBucket: "" };
    const executed = { value: false, parameters: () => before };
    const created = { parameters: [] as readonly { ParameterKey: string; ParameterValue: string }[] };
    const { ops, changeSetId, name } = await serialOps(world, executed, created);
    ops.createChangeSet = () => Promise.reject(new WindowJournalHold("proposal held for test"));
    const aws = awsFor(executed, changeSetId, name, created);
    const result = await applyBootstrapStackChange(
      { aws, sleep: () => Promise.resolve(), pollMs: 1 },
      {
        url: "https://example.invalid/template.yaml",
        region: REGION,
        issue: () => Promise.resolve(ops),
        verifyInputs: () => Promise.resolve({ stackId: STACK_ID }),
      },
      "a06c",
      before,
      { AuthorityBucket: BUCKET },
      () => Promise.resolve(true),
    );
    expect(result).toContain("proposal held for test");
    expect(executed.value).toBe(false);
  });

  it("reports a recovery proposal hold as refused, not a crash", async () => {
    const world = new WindowWorld(ACCOUNT);
    world.stack(REGION, STACK, "CREATE_COMPLETE");
    const live: Record<string, string> = { InstallId: INSTALL, AuthorityBucket: "" };
    const executed = { value: false, parameters: () => live };
    const created = { parameters: [] as readonly { ParameterKey: string; ParameterValue: string }[] };
    const packed = await serialOps(world, executed, created);
    packed.ops.createChangeSet = () => Promise.reject(new WindowJournalHold("recovery proposal held"));
    const aws = awsFor(executed, packed.changeSetId, packed.name, created);
    const out = await runA06c({
      aws,
      gate: null,
      releaseSha256: "a".repeat(64),
      recovery: { ops: packed.ops, region: REGION, nonce: () => "testnonce123" },
      confirm: () => Promise.resolve(true),
      sleep: () => Promise.resolve(),
      pollMs: 1,
    });
    expect(out.state).toBe("refused");
    expect(out.state === "refused" ? out.detail : "").toContain("recovery proposal held");
    expect(executed.value).toBe(false);
  });
});

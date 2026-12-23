import { describe, expect, it } from "vitest";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { regionalWindow } from "../install/__fixtures__/regional-window.js";
import { ACCOUNT, fakeAws, hubAct, memoryJournal } from "./__fixtures__/acts.js";
import { doorPrepare, executeThroughDoor, scopedInstallId } from "./dispatch.js";
import type { LocalStackOps } from "./gate-client.js";

const REGION = "eu-central-1";
const INSTALL = "abcd2345";
const T0 = Date.parse("2026-09-12T10:00:00.000Z");
const TEMPLATE_SHA = "b".repeat(64);
const STACK = "wardensec-hub-global";
const STACK_ID = `arn:aws:cloudformation:us-east-1:${ACCOUNT}:stack/${STACK}/00000000-0000-4000-8000-000000000001`;
const CHANGE_SET_ID = `arn:aws:cloudformation:us-east-1:${ACCOUNT}:changeSet/wardensec-test/00000000-0000-4000-8000-000000000002`;

const ground = (release: unknown, journalDir = "/journal") =>
  ({ release, journalDir }) as unknown as Parameters<typeof scopedInstallId>[0];
const depsOf = (approvedReaderInstallId?: string, files?: unknown) =>
  ({ approvedReaderInstallId, files }) as unknown as Parameters<typeof scopedInstallId>[1];

function makeDoorContext() {
  const act = hubAct({
    id: "A07",
    stack: {
      name: STACK,
      templateFile: "wardensec-hub.yaml",
      region: "us-east-1",
      account: ACCOUNT,
      capabilities: ["CAPABILITY_IAM"],
    },
  });
  let stackReads = 0;
  const aws = fakeAws((action, input) => {
    if (action === "GetTemplateSummary") {
      return {
        Parameters: [],
        ResourceTypes: ["AWS::Lambda::Function"],
        Capabilities: ["CAPABILITY_IAM"],
        DeclaredTransforms: [],
      };
    }
    if (action === "DescribeStacks") {
      stackReads++;
      if (stackReads === 1) throw Object.assign(new Error("not found"), { name: "ValidationError" });
      return {
        Stacks: [
          {
            StackId: STACK_ID,
            StackStatus: "CREATE_COMPLETE",
            CreationTime: new Date(T0),
            Parameters: [],
            Tags: [],
          },
        ],
      };
    }
    if (action === "DescribeChangeSet") {
      return {
        ChangeSetName: input.ChangeSetName,
        ChangeSetId: CHANGE_SET_ID,
        StackId: STACK_ID,
        StackName: STACK,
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
    }
    if (action === "DescribeStackEvents") return { StackEvents: [] };
    throw new Error(`unscripted ${action}`);
  });
  const journal = memoryJournal();
  let tick = T0;
  const g = {
    aws: aws.aws,
    account: ACCOUNT,
    arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/test`,
    session: {
      region: REGION,
      profile: "test",
      expiresAt: new Date(T0 + 8 * 3_600_000),
      credentials: { accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "secret", sessionToken: "token" },
    },
    observeReadOnly: <T>(x: T) => x,
    journal: journal.journal,
    journalDir: "/journal",
    capabilitiesFile: "/caps.json",
    answers: { watchScope: "account" },
    orgId: null,
    release: { bucket: "wardensec-release", region: REGION, release: "v0.1.0", installId: INSTALL },
    catalogue: {
      templates: new Map([["A07", { file: "wardensec-hub.yaml", sha256: TEMPLATE_SHA }]]),
      acts: new Map([["A07", act]]),
      inputs: new Map(),
      parameters: new Map(),
      defaults: new Map(),
      fixed: new Map(),
      typed: new Map(),
    },
  } as unknown as Parameters<typeof doorPrepare>[0];
  const deps = {
    now: () => {
      tick += 1000;
      return tick;
    },
    sleep: () => Promise.resolve(),
    stdout: () => undefined,
    stderr: () => undefined,
  } as unknown as Parameters<typeof doorPrepare>[1];
  return { act, g, deps };
}

describe("the install identity carried from the approved scope", () => {
  it("prefers the verified release location's install id", () => {
    expect(scopedInstallId(ground({ installId: "abcd2345" }), depsOf("wxyz2345"))).toBe("abcd2345");
  });

  it("falls back to the approved reader's install id when the release is unread", () => {
    expect(scopedInstallId(ground({ unread: "no release" }), depsOf("wxyz2345"))).toBe("wxyz2345");
  });

  it("is transferred into Prepared by doorPrepare from the approved scope alone", async () => {
    const { act, g, deps } = makeDoorContext();
    const res = await doorPrepare(g, deps, act, {}, false);
    expect(res.ok).toBe(true);
    if (!res.ok) throw new Error(res.lines.join("\n"));
    expect(res.prepared.plan.parameters.InstallId).toBeUndefined();
    expect(res.prepared.installId).toBe(INSTALL);
  });

  it("is transferred into executeAct by executeThroughDoor even when Prepared omits installId", async () => {
    const { act, g, deps } = makeDoorContext();
    const res = await doorPrepare(g, deps, act, {}, false);
    expect(res.ok).toBe(true);
    if (!res.ok) throw new Error(res.lines.join("\n"));
    // Strip prepared.installId so executeThroughDoor's own scopedInstallId spread is the sole source.
    const { installId: _omitted, ...preparedWithoutInstallId } = res.prepared;
    expect("installId" in preparedWithoutInstallId).toBe(false);

    const world = new WindowWorld(ACCOUNT);
    world.stack("us-east-1", STACK, "CREATE_COMPLETE");
    const serial = await regionalWindow(world, INSTALL, REGION);
    const seenMarkers: ReturnType<typeof serial.markers> = [];
    const ops: LocalStackOps = {
      residual: "test",
      window: serial.window,
      createChangeSet: (input, inputRegion) =>
        serial.send(inputRegion, "CreateChangeSet", { ...input, RoleARN: serial.roleArn }, () =>
          Promise.resolve({ id: CHANGE_SET_ID, stackId: STACK_ID }),
        ),
      executeChangeSet: (input) => {
        seenMarkers.push(...serial.markers());
        return serial.send(
          input.region,
          "ExecuteChangeSet",
          { StackName: input.stackId, ChangeSetName: input.changeSetId, ClientRequestToken: input.clientToken },
          () => {
            world.op("us-east-1", STACK, input.clientToken);
            return Promise.resolve();
          },
        );
      },
      deleteChangeSet: () => Promise.resolve(),
    };

    await executeThroughDoor(g, deps, ops, preparedWithoutInstallId, "flags", T0 + 8 * 3_600_000);
    expect(seenMarkers).toContainEqual(
      expect.objectContaining({
        stack: STACK,
        exact: { stackId: STACK_ID, owner: INSTALL },
      }),
    );
    expect((await serial.journal.read())?.state.phase).toBe("released");
  });

  it("is undefined when no scope source verifies an install id", () => {
    expect(scopedInstallId(ground({ unread: "no release" }), depsOf(undefined))).toBeUndefined();
  });
});

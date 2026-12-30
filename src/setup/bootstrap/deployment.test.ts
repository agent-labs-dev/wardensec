import { createHash } from "node:crypto";
import { readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { evaluate, type Policy } from "../../../tools/defend-iam.js";
import { AwsError, TransportError } from "../../awslite/http.js";
import { StackDoesNotExist } from "../../awslite/query.js";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { AwsCallError } from "../../install/aws-call.js";
import { SetupWindowSessionEnded } from "../../install/deploy-window-caller.js";
import { deploymentTemplateLocation } from "../../install/deployment-intent.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { observeCreate, observeUpdate } from "../__fixtures__/observe-update.js";
import type { Ledger } from "../gate-client.js";
import { setupSessionWindow } from "../session.js";
import {
  bootstrapChangeSetReceipts,
  bootstrapMutationReceipt,
  bootstrapProposalIntent,
} from "./change-set-receipts.js";
import {
  assumeSetupInstaller,
  type BootstrapDeploymentScope,
  bootstrapDeploymentPolicy,
  bootstrapStackOps,
  issueBootstrapStackOps,
  resumeDeploymentAuthority,
} from "./deployment.js";

const issuedAt = 1_900_000_000_000;
const windowMs = setupSessionWindow(15) * 1000;
const scope: BootstrapDeploymentScope = {
  account: "111122223333",
  homeRegion: "eu-west-1",
  region: "eu-west-1",
  installId: "abcd2345",
  hosting: "eks",
  stack: "wardensec-hub",
  name: "wardensec-a06-1-0123456789ab",
  templateSha256: "a".repeat(64),
  templateVersion: "version",
  windowSeconds: windowMs / 1000,
  session: { issuedAt, deadline: issuedAt + windowMs },
};
const deploy = `arn:aws:iam::${scope.account}:role/Wardensec-Deploy`;
const id = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
const stackId = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${scope.stack}/${id}`;
const changeSetId = `arn:aws:cloudformation:${scope.region}:${scope.account}:changeSet/${scope.name}/${id}`;
const { url } = deploymentTemplateLocation({
  account: scope.account,
  installId: scope.installId,
  stack: scope.stack,
  sha256: scope.templateSha256,
  version: scope.templateVersion,
  storeRegion: scope.homeRegion,
});
const request = {
  StackName: scope.stack,
  ChangeSetName: scope.name,
  ChangeSetType: "CREATE",
  TemplateURL: url,
  Parameters: [{ ParameterKey: "AuthorityGeneration", ParameterValue: "01" }],
};

function firstOperation(clientRequestToken: string | null) {
  return {
    next: null,
    items: [
      {
        stackId,
        operationId: "first",
        operationType: "CREATE_CHANGESET",
        clientRequestToken,
        time: new Date(issuedAt),
      },
    ],
  };
}

function fixture() {
  let ledger: Ledger = "pre_genesis";
  let time = scope.session.issuedAt;
  const call = vi.fn().mockResolvedValue({ Id: changeSetId, StackId: stackId });
  const ops = bootstrapStackOps(
    { aws: { call }, window: new WindowWorld().port() },
    scope,
    async () => ledger,
    () => time,
    {
      describeStackOperations: vi.fn().mockResolvedValue(firstOperation("approved")),
      describeStacks: vi.fn(),
      describeChangeSet: vi.fn(),
    },
  );
  return {
    ops,
    call,
    setLedger: (next: Ledger) => {
      ledger = next;
    },
    setTime: (next: number) => {
      time = next;
    },
  };
}

describe.each(["DeleteChangeSet", "SetStackPolicy", "UpdateTerminationProtection"] as const)(
  "restarting scoped %s",
  (operation) => {
    it.each(["before send", "after send", "after reply"] as const)("recovers when interrupted %s", async (cutoff) => {
      const dir = makeTempDir("configuration-receipts-");
      let sends = 0;
      let policy: unknown = operation === "UpdateTerminationProtection" ? "existing policy" : undefined;
      let proposalPresent = true;
      let enabled = false;
      const interrupted = new Error("Process exited");
      const make = (initial: boolean) => {
        const journal = bootstrapChangeSetReceipts(dir);
        const call = vi.fn().mockImplementation((_service, action, input: Record<string, unknown>) => {
          if (action === "GetStackPolicy") return Promise.resolve({ StackPolicyBody: policy });
          if (action === "UpdateTerminationProtection") enabled = true;
          if (action !== operation) return Promise.resolve({});
          sends++;
          if (operation === "DeleteChangeSet") proposalPresent = false;
          if (operation === "SetStackPolicy") policy = input.StackPolicyBody;
          if (initial && cutoff === "after send") throw interrupted;
          return Promise.resolve({});
        });
        return bootstrapStackOps(
          { aws: { call }, window: new WindowWorld().port() },
          {
            ...scope,
            claimMutation(request) {
              if (journal.recordIntent?.(request) === false) return false;
              if (initial && cutoff === "before send" && request.operation === operation) throw interrupted;
              return true;
            },
            acknowledgeMutation(request) {
              if (initial && cutoff === "after reply" && request.operation === operation) throw interrupted;
              journal.recordIntent?.({ ...request, outcome: "acknowledged" });
            },
            hasMutationReceipt(request) {
              return journal.hasIntent?.(request) ?? false;
            },
          },
          async () => "pre_genesis",
          () => issuedAt + (initial ? 0 : 1_000),
          {
            describeStacks: vi.fn().mockResolvedValue({
              next: null,
              items: [{ stackId, enableTerminationProtection: enabled }],
            }),
            describeStackOperations: vi.fn(),
            describeChangeSet: vi.fn().mockImplementation((arn, cursor, stack) => {
              expect([arn, cursor, stack]).toEqual([changeSetId, null, undefined]);
              if (!proposalPresent)
                return Promise.reject(
                  new AwsCallError("cloudformation", "DescribeChangeSet", "ChangeSetNotFound", 404),
                );
              return Promise.resolve({ changeSetId, stackId, executionStatus: "AVAILABLE" });
            }),
          },
        );
      };
      const invoke = (initial: boolean) => {
        const ops = make(initial);
        if (operation === "DeleteChangeSet") return ops.deleteChangeSet({ changeSetId, stackId, region: scope.region });
        if (!ops.enableTerminationProtection) throw new Error("Missing scoped protection and policy operations");
        return ops.enableTerminationProtection(stackId, scope.region);
      };
      if (cutoff === "after reply")
        await expect(invoke(true)).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN", cause: interrupted });
      else await expect(invoke(true)).rejects.toThrow("Process exited");

      const receiptDir = join(dir, "bootstrap-change-sets");
      const receipts = () =>
        readdirSync(receiptDir)
          .map((file) => readFileSync(join(receiptDir, file), "utf8"))
          .filter(
            (bytes) => bytes.includes(`"operation":"${operation}"`) && !bytes.includes('"outcome":"acknowledged"'),
          );
      const [recorded] = receipts();
      expect(recorded).toBeDefined();
      if (cutoff === "before send") {
        await expect(invoke(false)).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN", operation });
        expect(sends).toBe(0);
      } else {
        await expect(invoke(false)).resolves.toBeUndefined();
        expect(sends).toBe(1);
      }
      expect(receipts()).toEqual([recorded]);
    });
  },
);

it("retains a scoped configuration receipt when AWS returns 503 without conclusive evidence", async () => {
  const journal = bootstrapChangeSetReceipts(makeTempDir("configuration-server-error-"));
  const error = new AwsCallError("cloudformation", "DeleteChangeSet", "ServiceUnavailable", 503);
  const call = vi.fn().mockRejectedValue(error);
  const create = () =>
    bootstrapStackOps(
      { aws: { call }, window: new WindowWorld().port() },
      { ...scope, claimMutation: journal.recordIntent, discardRejectedMutation: journal.discardIntent },
      () => Promise.resolve("pre_genesis"),
      () => issuedAt,
      {
        describeChangeSet: vi.fn().mockResolvedValue({ stackId, changeSetId, executionStatus: "AVAILABLE" }),
        describeStacks: vi.fn(),
        describeStackOperations: vi.fn(),
      },
    );
  const input = { changeSetId, stackId, region: scope.region };
  await expect(create().deleteChangeSet(input)).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
  await expect(create().deleteChangeSet(input)).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
  expect(call).toHaveBeenCalledOnce();
});

it.each(["EXECUTE_COMPLETE", "AVAILABLE"] as const)(
  "settles a lost execute reply from the change set's execution status (%s), sending once",
  async (after) => {
    const journal = bootstrapChangeSetReceipts(makeTempDir("execute-receipts-"));
    let sends = 0;
    let executionStatus = "AVAILABLE";
    const call = vi.fn().mockImplementation((_service: string, action: string) => {
      if (action === "ExecuteChangeSet") {
        sends++;
        executionStatus = after;
        return Promise.reject(new AwsCallError("cloudformation", "ExecuteChangeSet", "ServiceUnavailable", 503));
      }
      return Promise.resolve({ Id: changeSetId, StackId: stackId });
    });
    const reads = {
      describeStacks: vi
        .fn()
        .mockResolvedValue({ next: null, items: [{ stackId, stackStatus: "REVIEW_IN_PROGRESS" }] }),
      describeStackOperations: vi.fn().mockResolvedValue(firstOperation("approved")),
      describeChangeSet: vi.fn().mockImplementation(() =>
        Promise.resolve({
          changeSetId,
          changeSetName: scope.name,
          stackId,
          stackName: scope.stack,
          executionStatus,
        }),
      ),
    };
    const create = () =>
      bootstrapStackOps(
        { aws: { call }, window: new WindowWorld().port() },
        { ...scope, claimMutation: journal.recordIntent, discardRejectedMutation: journal.discardIntent },
        () => Promise.resolve("pre_genesis"),
        () => issuedAt,
        reads,
      );
    const ops = create();
    await ops.createChangeSet({ ...request, ClientToken: "approved" }, scope.region);
    const input = { changeSetId, stackId, clientToken: "approved", region: scope.region };
    const onSend = vi.fn();
    const executed = ops.executeChangeSet({ ...input, onSend });
    if (after === "EXECUTE_COMPLETE") await expect(executed).resolves.toBeUndefined();
    else await expect(executed).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
    expect(sends).toBe(1);
    expect(call.mock.lastCall?.[4]).toMatchObject({ onSend });
  },
);

it("never adopts a same-named change set on another stack from an execute readback", async () => {
  const journal = bootstrapChangeSetReceipts(makeTempDir("execute-wrong-stack-"));
  let sends = 0;
  const otherStackId = stackId.replace(/f0$/, "f1");
  const call = vi.fn().mockImplementation((_service: string, action: string) => {
    if (action === "ExecuteChangeSet") {
      sends++;
      return Promise.reject(new AwsCallError("cloudformation", "ExecuteChangeSet", "ServiceUnavailable", 503));
    }
    return Promise.resolve({ Id: changeSetId, StackId: stackId });
  });
  const ops = bootstrapStackOps(
    { aws: { call }, window: new WindowWorld().port() },
    { ...scope, claimMutation: journal.recordIntent, discardRejectedMutation: journal.discardIntent },
    () => Promise.resolve("pre_genesis"),
    () => issuedAt,
    {
      describeStacks: vi
        .fn()
        .mockResolvedValue({ next: null, items: [{ stackId, stackStatus: "REVIEW_IN_PROGRESS" }] }),
      describeStackOperations: vi.fn().mockResolvedValue(firstOperation("approved")),
      describeChangeSet: vi.fn().mockImplementation(() =>
        Promise.resolve({
          changeSetId,
          changeSetName: scope.name,
          stackId: sends > 0 ? otherStackId : stackId,
          stackName: scope.stack,
          executionStatus: sends > 0 ? "EXECUTE_COMPLETE" : "AVAILABLE",
        }),
      ),
    },
  );
  await ops.createChangeSet({ ...request, ClientToken: "approved" }, scope.region);
  await expect(
    ops.executeChangeSet({ changeSetId, stackId, clientToken: "approved", region: scope.region }),
  ).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
  expect(sends).toBe(1);
});

function retryFixture() {
  let time = issuedAt;
  let ledger: Ledger = "pre_genesis";
  const retryId = changeSetId.replace(/e0$/, "e1").replace(/f0$/, "f1");
  const call = vi.fn().mockImplementation((_service: string, action: string, input: Record<string, unknown>) => {
    if (action === "DeleteChangeSet" || action === "ExecuteChangeSet") return Promise.resolve({});
    return Promise.resolve({ Id: input.ClientToken === "approved-retry" ? retryId : changeSetId, StackId: stackId });
  });
  const describeStacks = vi
    .fn()
    .mockResolvedValue({ next: null, items: [{ stackId, stackStatus: "REVIEW_IN_PROGRESS" }] });
  const describeChangeSet = vi.fn().mockResolvedValue({
    changeSetId,
    stackId,
    changeSetName: scope.name,
    stackName: scope.stack,
    status: "FAILED",
    executionStatus: "UNAVAILABLE",
  });
  const describeStackOperations = vi.fn().mockResolvedValue({
    next: null,
    items: [
      {
        stackId,
        operationId: "original",
        time: new Date(issuedAt),
        clientRequestToken: "approved",
        operationType: "CREATE_CHANGESET",
      },
    ],
  });
  const reads = { describeStacks, describeChangeSet, describeStackOperations };
  const door = { aws: { call }, window: new WindowWorld().port() };
  const make = (scoped: BootstrapDeploymentScope = scope) =>
    bootstrapStackOps(
      door,
      scoped,
      () => Promise.resolve(ledger),
      () => time,
      reads,
    );
  const target = { changeSetId, stackId, region: scope.region };
  return {
    call,
    reads,
    make,
    target,
    retryId,
    expire: () => {
      time = scope.session.deadline;
    },
    found: () => {
      ledger = "genesis";
    },
  };
}

describe("retry of the initial stack within its existing approval", () => {
  it("journals a replacement before sending and reads that exact proposal on restart", async () => {
    const f = retryFixture();
    const proposalJournal = bootstrapChangeSetReceipts(makeTempDir("bootstrap-replacement-"));
    const saved = vi.spyOn(proposalJournal, "recordProposal");
    const ops = f.make({ ...scope, proposalJournal });
    const approved = { ...request, ClientToken: "approved" };
    await ops.createChangeSet(approved, scope.region);
    saved.mockClear();
    const describeFailed = {
      changeSetId,
      stackId,
      changeSetName: scope.name,
      stackName: scope.stack,
      status: "FAILED",
      executionStatus: "UNAVAILABLE",
    };
    f.reads.describeChangeSet
      .mockResolvedValueOnce(describeFailed)
      .mockResolvedValue({ ...describeFailed, changeSetId: f.retryId });
    f.reads.describeStackOperations.mockImplementation((_id, _next, arn) =>
      Promise.resolve({
        next: null,
        items: [
          {
            stackId,
            operationId: "same",
            time: new Date(issuedAt),
            operationType: "CREATE_CHANGESET",
            clientRequestToken: arn === f.retryId ? "approved-retry" : "approved",
          },
        ],
      }),
    );
    f.call.mockImplementation((_service, action) => {
      if (action === "DeleteChangeSet") return Promise.resolve({});
      expect(saved).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          request: expect.objectContaining({ ClientToken: "approved-retry", StackName: stackId }),
        }),
        issuedAt,
      );
      throw new AwsCallError("cloudformation", "CreateChangeSet", "Timeout", null);
    });
    await expect(ops.retryInitialChangeSet?.(f.target)).resolves.toEqual({
      changeSetId: f.retryId,
      clientToken: "approved-retry",
    });
    const before = f.call.mock.calls.length;
    // The replacement the receipt names reads back on its review shell exactly as sent, under the approved role.
    f.reads.describeStacks.mockResolvedValue({
      next: null,
      items: [{ stackId, stackStatus: "REVIEW_IN_PROGRESS", roleArn: deploy }],
    });
    f.reads.describeChangeSet.mockResolvedValue({
      ...describeFailed,
      changeSetId: f.retryId,
      status: "CREATE_COMPLETE",
      executionStatus: "AVAILABLE",
      parameters: request.Parameters,
      capabilities: [],
      notificationArns: [],
      tags: [
        { Key: "product", Value: "wardensec" },
        { Key: "wardensec:install", Value: scope.installId },
      ],
      includeNestedStacks: false,
    });
    const resumed = f.make({ ...scope, plannedStackId: stackId, proposalJournal });
    await expect(resumed.createChangeSet(approved, scope.region)).resolves.toEqual({
      id: f.retryId,
      stackId,
      clientToken: "approved-retry",
    });
    expect(f.call.mock.calls).toHaveLength(before);
    expect(f.reads.describeStackOperations).toHaveBeenCalledWith(stackId, null, f.retryId);
  });

  it("refuses unknown with nothing sent when only the replacement's kept reply remains of the attempt", async () => {
    const f = retryFixture();
    const dir = makeTempDir("bootstrap-replacement-unsaved-");
    const proposalJournal = bootstrapChangeSetReceipts(dir);
    const approved = { ...request, ClientToken: "approved" };
    const parent = join(dir, "bootstrap-change-sets");
    const replies = () => readdirSync(parent).filter((file) => file.endsWith(".proposal-ack.json"));
    const ops = f.make({ ...scope, proposalJournal });
    await ops.createChangeSet(approved, scope.region);
    const first = replies();
    await expect(ops.retryInitialChangeSet?.(f.target)).resolves.toMatchObject({ changeSetId: f.retryId });
    expect(first).toHaveLength(1);
    expect(replies()).toHaveLength(2);
    for (const file of readdirSync(parent).filter(
      (name) => name.endsWith(".proposal-intent.json") || first.includes(name),
    ))
      renameSync(join(parent, file), join(dir, file));
    expect(replies()).toHaveLength(1);
    const kept = readdirSync(parent)
      .sort()
      .map((file) => [file, readFileSync(join(parent, file), "utf8")]);
    const before = f.call.mock.calls.length;
    const resumed = f.make({ ...scope, plannedStackId: stackId, proposalJournal });
    await expect(resumed.createChangeSet(approved, scope.region)).rejects.toMatchObject({
      code: "CFN_OUTCOME_UNKNOWN",
      cause: expect.objectContaining({ message: "a reply to this attempt is kept without its saved request" }),
    });
    expect(f.call.mock.calls).toHaveLength(before);
    expect(
      readdirSync(parent)
        .sort()
        .map((file) => [file, readFileSync(join(parent, file), "utf8")]),
    ).toEqual(kept);
  });

  it("refuses unknown with nothing sent when only the replacement's kept reply remains of an attempt whose token was drawn", async () => {
    const f = retryFixture();
    const dir = makeTempDir("bootstrap-replacement-drawn-");
    const proposalJournal = bootstrapChangeSetReceipts(dir);
    const supplied = ["approved", "later"];
    const drawn = { walkProof: vi.fn(), newToken: () => supplied.shift() ?? "spent" };
    const planned = { ...request, ClientToken: "planned" };
    const parent = join(dir, "bootstrap-change-sets");
    const replies = () => readdirSync(parent).filter((file) => file.endsWith(".proposal-ack.json"));
    const ops = f.make({ ...scope, ...drawn, proposalJournal });
    await expect(ops.createChangeSet(planned, scope.region)).resolves.toMatchObject({ clientToken: "approved" });
    const first = replies();
    f.reads.describeChangeSet
      .mockResolvedValueOnce({
        changeSetId,
        stackId,
        changeSetName: scope.name,
        stackName: scope.stack,
        status: "FAILED",
        executionStatus: "UNAVAILABLE",
      })
      .mockRejectedValueOnce(new AwsCallError("cloudformation", "DescribeChangeSet", "ChangeSetNotFound", 404));
    await expect(ops.retryInitialChangeSet?.(f.target)).resolves.toMatchObject({
      changeSetId: f.retryId,
      clientToken: "approved-retry",
    });
    expect(first).toHaveLength(1);
    expect(replies()).toHaveLength(2);
    for (const file of readdirSync(parent).filter(
      (name) => name.endsWith(".proposal-intent.json") || first.includes(name),
    ))
      renameSync(join(parent, file), join(dir, file));
    expect(replies()).toHaveLength(1);
    const kept = readdirSync(parent)
      .sort()
      .map((file) => [file, readFileSync(join(parent, file), "utf8")]);
    const before = f.call.mock.calls.length;
    const resumed = f.make({ ...scope, ...drawn, proposalJournal });
    await expect(resumed.createChangeSet(planned, scope.region)).rejects.toMatchObject({
      code: "CFN_OUTCOME_UNKNOWN",
      cause: expect.objectContaining({ message: "a reply to this attempt is kept without its saved request" }),
    });
    expect(f.call.mock.calls).toHaveLength(before);
    expect(supplied).toEqual(["later"]);
    expect(
      readdirSync(parent)
        .sort()
        .map((file) => [file, readFileSync(join(parent, file), "utf8")]),
    ).toEqual(kept);
  });

  it("keeps a replacement receipt and refuses a different ARN on restart", async () => {
    const f = retryFixture();
    const proposalJournal = bootstrapChangeSetReceipts(makeTempDir("bootstrap-replacement-arn-"));
    const approved = { ...request, ClientToken: "approved" };
    const ops = f.make({ ...scope, proposalJournal });
    await ops.createChangeSet(approved, scope.region);
    await expect(ops.retryInitialChangeSet?.(f.target)).resolves.toMatchObject({ changeSetId: f.retryId });

    const before = f.call.mock.calls.length;
    const resumed = f.make({ ...scope, plannedStackId: stackId, proposalJournal });
    // The reader now returns the old ARN in response to a read of the recorded replacement.
    await expect(resumed.createChangeSet(approved, scope.region)).rejects.toMatchObject({
      code: "CFN_OUTCOME_UNKNOWN",
    });
    expect(f.reads.describeChangeSet).toHaveBeenCalledWith(f.retryId, null);
    expect(f.call.mock.calls).toHaveLength(before);
  });

  it.each([
    ["FAILED", "UNAVAILABLE", false],
    ["CREATE_COMPLETE", "AVAILABLE", true],
  ] as const)("decides a replied replacement read %s from its kept reply alone", async (status, execution, adopts) => {
    const f = retryFixture();
    const dir = makeTempDir("bootstrap-replacement-reply-");
    const proposalJournal = bootstrapChangeSetReceipts(dir);
    const approved = { ...request, ClientToken: "approved" };
    const ops = f.make({ ...scope, proposalJournal });
    await ops.createChangeSet(approved, scope.region);
    await expect(ops.retryInitialChangeSet?.(f.target)).resolves.toMatchObject({ changeSetId: f.retryId });
    const kept = readdirSync(join(dir, "bootstrap-change-sets")).filter((n) => n.endsWith(".proposal-ack.json"));
    expect(kept).toHaveLength(2);
    f.reads.describeStacks.mockResolvedValue({
      next: null,
      items: [{ stackId, stackStatus: "REVIEW_IN_PROGRESS", roleArn: deploy }],
    });
    f.reads.describeChangeSet.mockResolvedValue({
      changeSetId: f.retryId,
      changeSetName: scope.name,
      stackId,
      stackName: scope.stack,
      description: null,
      status,
      statusReason: null,
      executionStatus: execution,
      parameters: request.Parameters,
      capabilities: [],
      notificationArns: [],
      tags: [
        { Key: "product", Value: "wardensec" },
        { Key: "wardensec:install", Value: scope.installId },
      ],
      includeNestedStacks: false,
    });
    // The event history names the replacement's token on it either way.
    f.reads.describeStackOperations.mockResolvedValue({
      next: null,
      items: [
        {
          stackId,
          operationId: "replacement",
          time: new Date(issuedAt),
          operationType: "CREATE_CHANGESET",
          clientRequestToken: "approved-retry",
        },
      ],
    });
    const before = f.call.mock.calls.length;
    const resumed = f.make({ ...scope, plannedStackId: stackId, proposalJournal });
    const result = resumed.createChangeSet(approved, scope.region);
    if (adopts) await expect(result).resolves.toMatchObject({ id: f.retryId, clientToken: "approved-retry" });
    else await expect(result).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
    expect(f.call.mock.calls).toHaveLength(before);
  });

  it("recreates only its exact failed proposal on the same review shell and in the same session", async () => {
    const f = retryFixture();
    const ops = f.make();
    const parameters = [
      { ParameterKey: "AuthorityGeneration", ParameterValue: "01" },
      { ParameterKey: "GateBootstrap", ParameterValue: "no" },
    ];
    const asserted = { ...request, ClientToken: "approved", Parameters: parameters };
    await ops.createChangeSet(asserted, scope.region);
    parameters[1] = { ParameterKey: "GateBootstrap", ParameterValue: "yes" };
    await expect(ops.retryInitialChangeSet?.(f.target)).resolves.toEqual({
      changeSetId: f.retryId,
      clientToken: "approved-retry",
    });
    expect(f.call.mock.calls.map(([, action]) => action)).toEqual([
      "CreateChangeSet",
      "DeleteChangeSet",
      "CreateChangeSet",
    ]);
    const first = f.call.mock.calls[0]?.[2];
    observeCreate("Initial CREATE retry", f.call.mock.calls[2]?.[2]);
    expect(f.call.mock.calls[2]?.[2]).toEqual({
      ...first,
      StackName: stackId,
      ClientToken: "approved-retry",
      RoleARN: deploy,
      TemplateURL: url,
      Parameters: [request.Parameters[0], { ParameterKey: "GateBootstrap", ParameterValue: "no" }],
    });
    await expect(ops.retryInitialChangeSet?.(f.target)).resolves.toBeNull();
    expect(f.call).toHaveBeenCalledTimes(3);
    f.reads.describeChangeSet.mockResolvedValue({
      changeSetId: f.retryId,
      stackId,
      changeSetName: scope.name,
      stackName: scope.stack,
      status: "CREATE_COMPLETE",
      executionStatus: "AVAILABLE",
    });
    await ops.executeChangeSet({ ...f.target, changeSetId: f.retryId, clientToken: "approved-retry" });
    expect(f.call.mock.lastCall?.slice(0, 3)).toEqual([
      "cloudformation",
      "ExecuteChangeSet",
      { StackName: stackId, ChangeSetName: f.retryId, ClientRequestToken: "approved-retry" },
    ]);
  });

  it.each([
    "expiry",
    "founding",
    "another session",
    "another stack",
    "a terminal rollback",
    "a nested change set",
  ] as const)("refuses a retry after %s before any cleanup", async (condition) => {
    const f = retryFixture();
    const ops = f.make();
    await ops.createChangeSet({ ...request, ClientToken: "approved" }, scope.region);
    if (condition === "expiry") f.expire();
    if (condition === "founding") f.found();
    if (condition === "another stack")
      f.reads.describeStacks.mockResolvedValue({
        next: null,
        items: [{ stackId: stackId + "x", stackStatus: "REVIEW_IN_PROGRESS" }],
      });
    if (condition === "a terminal rollback")
      f.reads.describeStacks.mockResolvedValue({
        next: null,
        items: [{ stackId, stackStatus: "ROLLBACK_COMPLETE" }],
      });
    if (condition === "a nested change set")
      f.reads.describeChangeSet.mockResolvedValue({
        changeSetId,
        stackId,
        changeSetName: scope.name,
        stackName: scope.stack,
        status: "FAILED",
        executionStatus: "UNAVAILABLE",
        includeNestedStacks: true,
      });
    const caller = condition === "another session" ? f.make() : ops;
    const retry = caller.retryInitialChangeSet?.(f.target);
    if (condition === "expiry") await expect(retry).rejects.toMatchObject({ code: "BOOTSTRAP_APPROVAL_EXPIRED" });
    else if (condition === "founding") await expect(retry).rejects.toMatchObject({ code: "BOOTSTRAP_FOUNDING_CLOSED" });
    else await expect(retry).resolves.toBeNull();
    expect(f.call.mock.calls.map(([, action]) => action)).toEqual(["CreateChangeSet"]);
  });

  it("leaves a prior failed proposal without a saved request untouched in a new setup session", async () => {
    const f = retryFixture();
    const ops = bootstrapStackOps(
      { aws: { call: f.call }, window: new WindowWorld().port() },
      { ...scope, plannedStackId: stackId },
      () => Promise.resolve("pre_genesis"),
      () => issuedAt,
      f.reads,
    );
    await expect(ops.createChangeSet({ ...request, ClientToken: "approved" }, scope.region)).rejects.toMatchObject({
      code: "CFN_OUTCOME_UNKNOWN",
    });
    expect(f.call).not.toHaveBeenCalled();
  });

  it("checks founding again after discarding the failed proposal", async () => {
    const f = retryFixture();
    const ops = f.make();
    await ops.createChangeSet({ ...request, ClientToken: "approved" }, scope.region);
    f.call.mockImplementationOnce(() => {
      f.found();
      return Promise.resolve({});
    });
    await expect(ops.retryInitialChangeSet?.(f.target)).rejects.toMatchObject({ code: "BOOTSTRAP_FOUNDING_CLOSED" });
    expect(f.call.mock.calls.map(([, action]) => action)).toEqual(["CreateChangeSet", "DeleteChangeSet"]);
  });
});

describe("bootstrap deployment before founding", () => {
  it("distinguishes an expired bootstrap window from an invalid one before requesting a role", async () => {
    const call = vi.fn();
    const issue = (deadline: number) =>
      issueBootstrapStackOps({
        source: { aws: { call }, window: new WindowWorld().port() },
        scope: { ...scope, session: { issuedAt, deadline } },
        readLedger: async () => "pre_genesis",
        now: () => issuedAt + windowMs,
      });
    await expect(issue(0)).resolves.toBeNull();
    await expect(issue(issuedAt + windowMs)).rejects.toBeInstanceOf(SetupWindowSessionEnded);
    expect(call).not.toHaveBeenCalled();
  });

  it("asks STS for a scoped session once, through the approved source, while the ledger is empty", async () => {
    const call = vi.fn().mockResolvedValue({
      AssumedRoleUser: {
        Arn: `arn:aws:sts::${scope.account}:assumed-role/Wardensec-BootstrapDeployment/wd-bootstrap-${scope.templateSha256.slice(0, 16)}`,
      },
      Credentials: {
        AccessKeyId: "unused-in-test",
        SecretAccessKey: "unused-in-test",
        SessionToken: "unused-in-test",
        Expiration: new Date(scope.session.deadline),
      },
    });
    const deps = {
      source: { aws: { call }, window: new WindowWorld().port() },
      scope,
      readLedger: vi.fn().mockResolvedValue("genesis"),
      now: () => scope.session.issuedAt,
    };
    await expect(issueBootstrapStackOps(deps)).resolves.toBeNull();
    expect(call).not.toHaveBeenCalled();
    deps.readLedger.mockResolvedValue("pre_genesis");
    await expect(issueBootstrapStackOps(deps)).resolves.toHaveProperty("createChangeSet");
    expect(call.mock.lastCall?.slice(0, 3)).toEqual([
      "sts",
      "AssumeRole",
      expect.objectContaining({
        RoleArn: `arn:aws:iam::${scope.account}:role/Wardensec-BootstrapDeployment`,
        ExternalId: scope.installId,
        DurationSeconds: scope.windowSeconds,
        Policy: JSON.stringify(bootstrapDeploymentPolicy(scope)),
      }),
    ]);
  });
  it("holds a deadline within a second to the whole second STS states as the session's end", async () => {
    // The approved source was copied at .300 past a second; the request lands at .800 past a later one.
    const session = { issuedAt: issuedAt + 300, deadline: issuedAt + 300 + windowMs };
    const at = issuedAt + 800;
    const call = vi.fn((_service: string, _action: string, input: { DurationSeconds: number }) =>
      Promise.resolve({
        AssumedRoleUser: {
          Arn: `arn:aws:sts::${scope.account}:assumed-role/Wardensec-BootstrapDeployment/wd-bootstrap-${scope.templateSha256.slice(0, 16)}`,
        },
        Credentials: {
          AccessKeyId: "unused-in-test",
          SecretAccessKey: "unused-in-test",
          SessionToken: "unused-in-test",
          Expiration: new Date(Math.floor(at / 1000) * 1000 + input.DurationSeconds * 1000),
        },
      }),
    );
    const issue = (now: () => number) =>
      issueBootstrapStackOps({
        source: { aws: { call } as never, window: new WindowWorld().port() },
        scope: { ...scope, session },
        readLedger: () => Promise.resolve("pre_genesis" as const),
        now,
      });
    const ops = await issue(() => at);
    expect(ops).toHaveProperty("createChangeSet");
    const whole = { ...scope, session: { ...session, deadline: issuedAt + windowMs } };
    expect(call.mock.lastCall?.[2]).toMatchObject({
      DurationSeconds: windowMs / 1000,
      Policy: JSON.stringify(bootstrapDeploymentPolicy(whole)),
    });
    const clock = vi.fn().mockReturnValueOnce(at).mockReturnValue(whole.session.deadline);
    await expect(issue(clock)).rejects.toBeInstanceOf(SetupWindowSessionEnded);
    expect(call).toHaveBeenCalledTimes(2);
  });

  it("allows a pinned initial stack, then refuses to execute when founding lands", async () => {
    const { ops, call, setLedger } = fixture();
    await expect(ops.createChangeSet({ ...request, ClientToken: "approved" }, scope.region)).resolves.toEqual({
      id: changeSetId,
      stackId,
    });
    expect(call.mock.lastCall?.[2]).toMatchObject({ RoleARN: deploy, TemplateURL: url });
    setLedger("genesis");
    await expect(
      ops.executeChangeSet({ changeSetId, stackId, clientToken: scope.name, region: scope.region }),
    ).rejects.toMatchObject({ code: "BOOTSTRAP_FOUNDING_CLOSED" });
    await expect(ops.createChangeSet(request, scope.region)).rejects.toMatchObject({
      code: "BOOTSTRAP_FOUNDING_CLOSED",
    });
    expect(call).toHaveBeenCalledTimes(1);
  });

  it("refuses at the approved deadline or when founding could not be read", async () => {
    const { ops, call, setLedger, setTime } = fixture();
    setLedger({ unread: "unreadable ledger" });
    await expect(ops.createChangeSet(request, scope.region)).rejects.toMatchObject({
      code: "BOOTSTRAP_FOUNDING_CLOSED",
    });
    setLedger("pre_genesis");
    setTime(scope.session.deadline);
    await expect(ops.createChangeSet(request, scope.region)).rejects.toMatchObject({
      code: "BOOTSTRAP_APPROVAL_EXPIRED",
    });
    expect(call).not.toHaveBeenCalled();
  });

  it("refuses all remaining bootstrap stack writes after the founding record", async () => {
    const { ops, call, setLedger } = fixture();
    setLedger("genesis");
    const stackId =
      "arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-hub/01234567-0000-0000-0000-000000000001";
    const changeSetId = `arn:aws:cloudformation:us-east-1:111122223333:changeSet/${scope.name}/01234567-0000-0000-0000-000000000001`;
    const target = { stackId, changeSetId, region: scope.region };
    await expect(ops.executeChangeSet({ ...target, clientToken: "test" })).rejects.toMatchObject({
      code: "BOOTSTRAP_FOUNDING_CLOSED",
    });
    await expect(ops.deleteChangeSet(target)).rejects.toMatchObject({ code: "BOOTSTRAP_FOUNDING_CLOSED" });
    await expect(ops.enableTerminationProtection?.(stackId, scope.region)).rejects.toMatchObject({
      code: "BOOTSTRAP_FOUNDING_CLOSED",
    });
    expect(call).not.toHaveBeenCalled();
  });

  it("cannot start a later ledger generation under bootstrap authority", async () => {
    const { ops, call } = fixture();
    await expect(
      ops.createChangeSet(
        {
          ...request,
          Parameters: [{ ParameterKey: "AuthorityGeneration", ParameterValue: "02" }],
        },
        scope.region,
      ),
    ).rejects.toMatchObject({ code: "BOOTSTRAP_DEPLOYMENT_OUTSIDE_PLAN" });
    expect(call).not.toHaveBeenCalled();
  });

  it("refuses an inline body, another role, a different URL and another stack", async () => {
    const { ops, call } = fixture();
    for (const patch of [
      { TemplateBody: "" },
      { RoleARN: "arn:aws:iam::111122223333:role/Other" },
      { TemplateURL: "https://example.test/other.yaml" },
      { StackName: "wardensec-base" },
    ]) {
      await expect(ops.createChangeSet({ ...request, ...patch }, scope.region)).rejects.toMatchObject({
        code: "BOOTSTRAP_DEPLOYMENT_OUTSIDE_PLAN",
      });
    }
    expect(call).not.toHaveBeenCalled();
  });

  it("pins the existing approval-session deadline, store URL and Deploy in the AWS session policy", () => {
    const policy = bootstrapDeploymentPolicy(scope);
    const DateLessThan = { "aws:CurrentTime": new Date(scope.session.deadline).toISOString() };
    for (const statement of policy.Statement)
      expect(
        statement.Condition && "DateLessThan" in statement.Condition ? statement.Condition.DateLessThan : undefined,
      ).toEqual(DateLessThan);
    expect(policy.Statement[0]?.Condition).toMatchObject({
      StringEquals: { "cloudformation:ChangeSetName": scope.name },
      StringLike: { "cloudformation:TemplateUrl": `${url.split("?", 1)[0]}?versionId=*` },
      ArnEquals: { "cloudformation:RoleArn": deploy },
      Null: { "cloudformation:TemplateUrl": "false" },
    });
    expect(JSON.stringify(policy).length).toBeLessThan(2048);
    expect(
      JSON.stringify(bootstrapDeploymentPolicy({ ...scope, templateVersion: "+".repeat(1024) })).length,
    ).toBeLessThan(2048);
  });

  it.each(["CREATE", "UPDATE"] as const)(
    "pins the v2 deployment role within the %s session policy size",
    (changeSetType) => {
      const policy = bootstrapDeploymentPolicy({
        ...scope,
        changeSetType,
        deployRoleSuffix: "V2",
        ...(changeSetType === "UPDATE" ? { plannedStackId: stackId } : {}),
      });
      expect(policy.Statement[0]?.Condition).toMatchObject({
        ArnEquals: { "cloudformation:RoleArn": `${deploy}V2` },
      });
      expect(policy.Statement.find(({ Action }) => Action === "iam:PassRole")?.Resource).toBe(`${deploy}V2`);
      expect(JSON.stringify(policy).length).toBeLessThanOrEqual(2048);
    },
  );

  it.each(["eu-central-1", "ap-southeast-2"])(
    "fits the longest regional stack from %s without changing the deadline or scope",
    (homeRegion) => {
      const region = "ap-northeast-1";
      const stack = `wardensec-member-audit-${region}`;
      const policy = bootstrapDeploymentPolicy({ ...scope, homeRegion, region, stack, deployRoleSuffix: "V2" });
      expect(JSON.stringify(policy).length).toBeLessThanOrEqual(2048);
      expect(policy.Statement).toHaveLength(5);
      for (const statement of policy.Statement) {
        const time =
          statement.Condition && "DateLessThan" in statement.Condition ? statement.Condition.DateLessThan : undefined;
        expect(Date.parse(time?.["aws:CurrentTime"] ?? "")).toBe(scope.session.deadline);
      }
      const resource = `arn:aws:cloudformation:${region}:${scope.account}:stack/${stack}/${id}`;
      const check = (at: number, target = resource) =>
        evaluate(
          {
            identity: [{ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }],
            session: [policy as unknown as Policy],
          },
          {
            principal: deploy,
            action: "cloudformation:ExecuteChangeSet",
            resource: target,
            context: { "aws:CurrentTime": new Date(at).toISOString(), "cloudformation:ChangeSetName": scope.name },
          },
        ).verdict;
      expect(check(scope.session.deadline - 1)).toBe("allow");
      expect(check(scope.session.deadline)).toBe("implicit deny");
      expect(check(scope.session.deadline - 1, resource.replace(stack, "wardensec-gate"))).toBe("implicit deny");
    },
  );

  it("keeps the exact-ARN UPDATE policy within STS's limit and puts the deadline on every operation", () => {
    const update: BootstrapDeploymentScope = { ...scope, changeSetType: "UPDATE", plannedStackId: stackId };
    const policy = bootstrapDeploymentPolicy(update);
    expect(JSON.stringify(policy).length).toBeLessThanOrEqual(2048);
    expect(
      policy.Statement.filter(({ Resource }) => Resource.includes(":stack/")).map(({ Resource }) => Resource),
    ).toEqual([stackId, stackId, stackId]);
    const context = {
      "cloudformation:TemplateUrl": url,
      "cloudformation:ChangeSetName": scope.name,
      "cloudformation:RoleArn": deploy,
    };
    const check = (resource: string, time?: number) =>
      evaluate(
        {
          identity: [{ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }],
          session: [policy as unknown as Policy],
        },
        {
          principal: deploy,
          action: "cloudformation:CreateChangeSet",
          resource,
          context: { ...context, ...(time === undefined ? {} : { "aws:CurrentTime": new Date(time).toISOString() }) },
        },
      ).verdict;
    expect(check(stackId, scope.session.deadline - 1)).toBe("allow");
    expect(check(stackId.replace(/.$/, "f"), scope.session.deadline - 1)).toBe("implicit deny");
    expect(check(stackId, scope.session.deadline)).toBe("explicit deny");
    expect(check(stackId)).toBe("explicit deny");
  });

  it("denies the AWS request at the deadline, with no template URL, or with another role", () => {
    const policy = bootstrapDeploymentPolicy(scope) as unknown as Policy;
    const docs = {
      identity: [{ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }] as Policy[],
      session: [policy],
    };
    const context = {
      "aws:CurrentTime": new Date(scope.session.issuedAt).toISOString(),
      "cloudformation:TemplateUrl": url,
      "cloudformation:ChangeSetName": scope.name,
      "cloudformation:RoleArn": deploy,
    };
    const check = (requestContext: Record<string, string>) =>
      evaluate(docs, {
        principal: `arn:aws:iam::${scope.account}:role/Setup`,
        action: "cloudformation:CreateChangeSet",
        resource: stackId,
        context: requestContext,
      }).verdict;
    expect(check(context)).toBe("allow");
    expect(check({ ...context, "aws:CurrentTime": new Date(scope.session.deadline).toISOString() })).toBe(
      "implicit deny",
    );
    expect(check({ ...context, "cloudformation:RoleArn": `${deploy}Other` })).toBe("implicit deny");
    const { "cloudformation:TemplateUrl": _, ...inline } = context;
    expect(check(inline)).toBe("implicit deny");
  });
});

describe("resuming an approved deployment", () => {
  const resumedAt = scope.session.deadline + 60_000;
  const fresh = { issuedAt: resumedAt, deadline: resumedAt + windowMs };
  const input = {
    approvalExpiresAt: issuedAt + 24 * 60 * 60_000,
    windowSeconds: scope.windowSeconds,
    now: () => resumedAt,
    currentSession: scope.session,
  };

  it("gets a new short window through the approval-session issuer after the previous window expires", async () => {
    const issueApprovedSession = vi.fn().mockResolvedValue(fresh);
    await expect(
      resumeDeploymentAuthority({ ...input, readLedger: async () => "pre_genesis", issueApprovedSession }),
    ).resolves.toEqual({ kind: "bootstrap", session: fresh });
    expect(issueApprovedSession).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(bootstrapDeploymentPolicy({ ...scope, session: fresh }))).toContain(
      new Date(fresh.deadline).toISOString(),
    );
  });

  it("selects the applier after founding without renewing bootstrap authority", async () => {
    const issueApprovedSession = vi.fn();
    await expect(
      resumeDeploymentAuthority({ ...input, readLedger: async () => "genesis", issueApprovedSession }),
    ).resolves.toEqual({ kind: "applier" });
    expect(issueApprovedSession).not.toHaveBeenCalled();
  });

  it("does not accept a renewed AWS session that would extend the approved short window", async () => {
    const issueApprovedSession = vi.fn().mockResolvedValue({ ...fresh, deadline: input.approvalExpiresAt });
    await expect(
      resumeDeploymentAuthority({ ...input, readLedger: async () => "pre_genesis", issueApprovedSession }),
    ).resolves.toEqual({ kind: "refused" });
  });

  it("refuses to renew an expired plan and rereads founding if it lands during issuance", async () => {
    const issueApprovedSession = vi.fn().mockResolvedValue(fresh);
    await expect(
      resumeDeploymentAuthority({
        ...input,
        approvalExpiresAt: resumedAt,
        readLedger: async () => "pre_genesis",
        issueApprovedSession,
      }),
    ).resolves.toEqual({ kind: "refused" });
    expect(issueApprovedSession).not.toHaveBeenCalled();
    const readLedger = vi
      .fn<() => Promise<Ledger>>()
      .mockResolvedValueOnce("pre_genesis")
      .mockResolvedValueOnce("genesis");
    await expect(resumeDeploymentAuthority({ ...input, readLedger, issueApprovedSession })).resolves.toEqual({
      kind: "applier",
    });
  });
});

describe("protected update proposal custody", () => {
  const update = { ...request, ChangeSetType: "UPDATE", ClientToken: "reviewed" };
  const old = changeSetId.replace(/f0$/, "e1");

  function proposals(initiallyHeld: boolean, firstError?: string, deleteError?: string, returnedStackId = stackId) {
    let held = initiallyHeld ? old : null;
    let creates = 0;
    const call = vi.fn((_service: string, action: string, input: Readonly<Record<string, unknown>>) => {
      if (action === "CreateChangeSet") {
        expect(input.StackName).toBe(stackId);
        creates += 1;
        if (creates === 1 && firstError) {
          held = old;
          throw new AwsCallError("cloudformation", action, firstError, 400);
        }
        if (held !== null) throw new AwsCallError("cloudformation", action, "AlreadyExistsException", 400);
        held = changeSetId;
        return Promise.resolve({ Id: changeSetId, StackId: returnedStackId });
      }
      if (action === "DeleteChangeSet") {
        if (deleteError) throw new AwsCallError("cloudformation", action, deleteError, 403);
        held = null;
      }
      return Promise.resolve({});
    });
    const reads = {
      describeStackOperations: vi.fn(),
      describeStacks: vi.fn().mockResolvedValue({ next: null, items: [{ stackId, stackStatus: "CREATE_COMPLETE" }] }),
      describeChangeSet: vi.fn(() =>
        held === null
          ? Promise.reject(new AwsCallError("cloudformation", "DescribeChangeSet", "ChangeSetNotFound", 404))
          : Promise.resolve({
              changeSetId: held,
              changeSetName: scope.name,
              stackName: scope.stack,
              stackId,
              includeNestedStacks: false,
              status: "CREATE_COMPLETE",
              executionStatus: "AVAILABLE",
            }),
      ),
    };
    const ops = bootstrapStackOps(
      { aws: { call } as never, window: new WindowWorld().port() },
      { ...scope, plannedStackId: stackId, changeSetType: "UPDATE" },
      () => Promise.resolve("pre_genesis"),
      () => issuedAt,
      reads as never,
    );
    return { ops, call, reads };
  }

  it.each([true, false])("binds a recovered update to the exact recorded proposal (%s)", async (matches) => {
    const f = proposals(false);
    let clientToken: unknown;
    f.call.mockImplementation((_service, action, input) => {
      expect(action).toBe("CreateChangeSet");
      clientToken = input.ClientToken;
      throw new AwsCallError("cloudformation", action, "Timeout", null);
    });
    f.reads.describeChangeSet.mockResolvedValue({
      changeSetId,
      stackId,
      changeSetName: scope.name,
      stackName: scope.stack,
      includeNestedStacks: false,
      status: "CREATE_COMPLETE",
      executionStatus: "AVAILABLE",
    });
    f.reads.describeStackOperations.mockImplementation((_id, _next, arn) =>
      Promise.resolve({
        next: null,
        items:
          matches && arn === changeSetId
            ? [
                {
                  stackId,
                  operationId: "submitted",
                  operationType: "CREATE_CHANGESET",
                  clientRequestToken: clientToken,
                  time: new Date(issuedAt),
                },
              ]
            : [],
      }),
    );
    const created = f.ops.createChangeSet(update, scope.region);
    if (matches) await expect(created).resolves.toEqual({ id: changeSetId, stackId });
    else await expect(created).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
    expect(f.reads.describeStackOperations).toHaveBeenCalledWith(stackId, null, changeSetId);
    expect(f.call).toHaveBeenCalledOnce();
  });

  it.each([
    { initiallyHeld: true, error: undefined },
    { initiallyHeld: false, error: "AlreadyExistsException" },
  ])("keeps a colliding update whose origin is unproven", async ({ initiallyHeld, error }) => {
    const { ops, call } = proposals(initiallyHeld, error);
    await expect(ops.createChangeSet(update, scope.region)).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
    await expect(
      ops.executeChangeSet({ changeSetId: old, stackId, region: scope.region, clientToken: "reviewed" }),
    ).rejects.toMatchObject({ code: "BOOTSTRAP_CHANGE_SET_ORIGIN_UNREAD" });
    expect(call.mock.calls.map(([, action]) => action)).toEqual(["CreateChangeSet"]);
    observeUpdate("Existing stack retry", "shared", call.mock.calls[0]?.[2]);
  });

  it.each(["clean", "template", "parameter", "stack", "rehashed stack"] as const)(
    "loads an outstanding UPDATE by approval before choosing a token (%s receipt)",
    async (field) => {
      const journalPath = makeTempDir("bootstrap-update-intent-");
      const f = proposals(false);
      const newToken = vi.fn(() => "saved-update-token");
      const walkProof = vi.fn();
      const candidate = {
        ...update,
        Parameters: [...request.Parameters, { ParameterKey: "Example", ParameterValue: "approved-value" }],
      };
      const firstSession = (issued: number) =>
        bootstrapStackOps(
          { aws: { call: f.call } as never, window: new WindowWorld().port() },
          {
            ...scope,
            newToken,
            walkProof,
            approval: "approved-round-two",
            session: { ...scope.session, issuedAt: issued },
            plannedStackId: stackId,
            changeSetType: "UPDATE",
            proposalJournal: bootstrapChangeSetReceipts(journalPath),
          },
          async () => "pre_genesis",
          () => issued,
          f.reads as never,
        );
      let sent: Readonly<Record<string, unknown>> | undefined;
      f.call.mockImplementation((_service, action, request) => {
        expect(action).toBe("CreateChangeSet");
        sent = request;
        throw new AwsCallError("cloudformation", action, "Timeout", null);
      });
      f.reads.describeStackOperations.mockResolvedValue({ items: [], next: null });
      await expect(firstSession(issuedAt).createChangeSet(candidate, scope.region)).rejects.toMatchObject({
        code: "CFN_OUTCOME_UNKNOWN",
      });
      f.reads.describeChangeSet.mockResolvedValue({
        changeSetId,
        stackId,
        changeSetName: scope.name,
        stackName: scope.stack,
        status: "CREATE_COMPLETE",
        executionStatus: "AVAILABLE",
        includeNestedStacks: false,
      });
      f.reads.describeStackOperations.mockImplementation(async (_id, _cursor, arn) => ({
        items:
          arn === changeSetId
            ? [
                {
                  stackId,
                  operationId: "original-update",
                  operationType: "CREATE_CHANGESET",
                  clientRequestToken: sent?.ClientToken,
                  time: new Date(issuedAt),
                },
              ]
            : [],
        next: null,
      }));
      if (field !== "clean") {
        const dir = join(journalPath, "bootstrap-change-sets");
        const file = readdirSync(dir).find((name) => name.endsWith(".proposal-intent.json"));
        if (!file) throw new Error("Missing indexed proposal");
        const path = join(dir, file);
        const stored = JSON.parse(readFileSync(path, "utf8"));
        const body = typeof stored.body === "string" ? JSON.parse(stored.body) : stored;
        const raw = JSON.stringify(body.saved.request);
        const changed =
          field === "template"
            ? raw.replace("versionId=version", "versionId=Version")
            : field === "parameter"
              ? raw.replace("approved-value", "Approved-value")
              : raw.replace("a5b6c7d8e9f0", "a5b6c7d8e9f1");
        expect(changed).not.toBe(raw);
        body.saved.request = JSON.parse(changed);
        if (typeof stored.body === "string") stored.body = JSON.stringify(body);
        if (field === "rehashed stack") stored.digest = createHash("sha256").update(stored.body).digest("hex");
        writeFileSync(path, JSON.stringify(stored));
        walkProof.mockClear();
        f.reads.describeStackOperations.mockClear();
        await expect(firstSession(issuedAt + 1).createChangeSet(candidate, scope.region)).rejects.toMatchObject({
          code: "BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH",
        });
        expect(f.reads.describeStackOperations).not.toHaveBeenCalled();
        expect(walkProof).not.toHaveBeenCalled();
        expect(f.call).toHaveBeenCalledOnce();
        return;
      }
      expect(newToken).toHaveBeenCalledOnce();
      newToken.mockClear();
      await expect(
        firstSession(issuedAt + 1).createChangeSet({ ...candidate, ClientToken: "new-candidate" }, scope.region),
      ).resolves.toEqual({ id: changeSetId, stackId });
      expect(newToken).not.toHaveBeenCalled();
      expect(f.call).toHaveBeenCalledOnce();
      expect(f.reads.describeStackOperations).toHaveBeenCalledWith(stackId, null, changeSetId);
    },
  );

  it("names the returned proposal and never executes it if AWS substituted the target stack", async () => {
    const { ops, call } = proposals(false, undefined, undefined, stackId.replace(/.$/, "f"));
    await expect(ops.createChangeSet(update, scope.region)).rejects.toMatchObject({
      code: "BOOTSTRAP_STACK_CHANGED",
      detail: `The stack identity changed while AWS prepared change set ${changeSetId}. Nothing was executed. Run warden setup go again.`,
    });
    await expect(
      ops.executeChangeSet({ changeSetId, stackId, region: scope.region, clientToken: "reviewed" }),
    ).rejects.toMatchObject({ code: "BOOTSTRAP_CHANGE_SET_ORIGIN_UNREAD" });
    expect(call.mock.calls.map(([, action]) => action)).toEqual(["CreateChangeSet"]);
  });

  it("propagates other create errors and leaves any found proposal unexecuted", async () => {
    const { ops, call } = proposals(false, "ValidationError");
    await expect(ops.createChangeSet(update, scope.region)).rejects.toMatchObject({ code: "ValidationError" });
    expect(call.mock.calls.map(([, action]) => action)).toEqual(["CreateChangeSet"]);
  });
});

it("does not retire a name-only CREATE using an ARN supplied by its receipt (T-A)", async () => {
  const dir = makeTempDir("scoped-create-retirement-");
  const journal = bootstrapChangeSetReceipts(dir);
  const token = "original-token";
  const otherStack = stackId.replace(/.$/, "1");
  const otherProposal = changeSetId.replace(/.$/, "1");
  const wire = {
    ...request,
    RoleARN: deploy,
    Tags: [
      { Key: "product", Value: "wardensec" },
      { Key: "wardensec:install", Value: scope.installId },
    ],
    ClientToken: token,
  };
  const intent = bootstrapProposalIntent(
    {
      name: scope.name,
      template: scope.templateSha256,
      install: scope.installId,
      account: scope.account,
      region: scope.region,
    },
    scope.stack,
    wire,
  );
  expect(journal.claimProposal?.(intent, { request: wire, started: issuedAt })).toBe(true);
  // The earlier replacement on the original stack was positively cleaned up.
  journal.record({ stack: scope.stack, name: scope.name, token: `${token}-retry`, stackId, changeSetId });
  journal.recordIntent?.({
    ...bootstrapMutationReceipt(scope, "DeleteChangeSet", { ChangeSetName: changeSetId, StackName: stackId }),
    terminalCleanup: true,
    outcome: "acknowledged",
  });
  const path = join(
    dir,
    "bootstrap-change-sets",
    `${createHash("sha256").update(intent).digest("hex")}.proposal-intent.json`,
  );
  const original = JSON.parse(readFileSync(path, "utf8"));
  const changed = JSON.parse(original.body);
  changed.saved.request.StackName = otherStack;
  const body = JSON.stringify(changed);
  writeFileSync(path, JSON.stringify({ body, digest: createHash("sha256").update(body).digest("hex") }));

  const call = vi.fn().mockResolvedValue({ Id: otherProposal, StackId: otherStack });
  const reads = {
    describeStacks: vi.fn(async (target: string) => ({
      next: null,
      items: [{ stackId: target === stackId ? stackId : otherStack }],
    })),
    describeChangeSet: vi.fn(async (_name: string, _next: null, target: string) => ({
      stackId: target,
      changeSetId: target === stackId ? changeSetId : otherProposal,
      stackName: scope.stack,
      changeSetName: scope.name,
    })),
    describeStackOperations: vi.fn(async (target: string) => ({
      next: null,
      items: [
        {
          stackId: target,
          operationId: "proposal",
          time: new Date(issuedAt),
          clientRequestToken: target === stackId ? token : "other-token",
          operationType: "CREATE_CHANGESET",
        },
      ],
    })),
  };
  const ops = bootstrapStackOps(
    { aws: { call }, window: new WindowWorld().port() },
    { ...scope, proposalJournal: journal, hasMutationReceipt: journal.hasIntent },
    async () => "pre_genesis",
    () => issuedAt,
    reads as never,
  );
  const result: unknown = await ops
    .createChangeSet({ ...request, ClientToken: "fresh-token" }, scope.region)
    .catch((error) => error);
  expect(
    call.mock.calls.map(([, action, input]) => [
      action,
      input.StackName === scope.stack ? otherStack : input.StackName,
    ]),
  ).toEqual([]);
  expect(result).toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
  expect(reads.describeStacks).toHaveBeenCalledWith(otherStack, null);
  expect(reads.describeStackOperations).toHaveBeenCalledWith(otherStack, null, otherProposal);
  expect(journal.findProposal?.(intent)?.request.StackName).toBe(otherStack);
});

it.each([true, false])(
  "refuses an UPDATE when the name changes stacks between approval read and send (T-C, journal %s)",
  async (durable) => {
    const otherStack = stackId.replace(/.$/, "1");
    const otherProposal = changeSetId.replace(/.$/, "1");
    const journal = bootstrapChangeSetReceipts(makeTempDir("scoped-update-changed-target-"));
    const reads = {
      describeStacks: vi
        .fn()
        .mockResolvedValueOnce({ next: null, items: [{ stackId, stackStatus: "CREATE_COMPLETE" }] })
        .mockResolvedValue({ next: null, items: [{ stackId: otherStack, stackStatus: "CREATE_COMPLETE" }] }),
      describeChangeSet: vi.fn(),
      describeStackOperations: vi.fn(),
    };
    const call = vi.fn().mockResolvedValue({ Id: otherProposal, StackId: otherStack });
    const walkProof = vi.fn();
    const ops = bootstrapStackOps(
      { aws: { call }, window: new WindowWorld().port() },
      { ...scope, walkProof, ...(durable ? { proposalJournal: journal } : {}) },
      async () => "pre_genesis",
      () => issuedAt,
      reads as never,
    );
    const result: unknown = await ops
      .createChangeSet({ ...request, ChangeSetType: "UPDATE" }, scope.region)
      .catch((error) => error);
    expect(call.mock.calls.map(([, action, input]) => [action, input.StackName])).toEqual([]);
    expect(result).toMatchObject({ code: "BOOTSTRAP_STACK_CHANGED" });
    expect(walkProof).not.toHaveBeenCalled();
    expect(reads.describeStacks.mock.calls).toEqual([
      [scope.stack, null],
      [scope.stack, null],
    ]);
  },
);

describe("restarting under the installer session, which cannot read stack operations", () => {
  const TEMPLATE_BODY = "Parameters: {AuthorityGeneration: {Type: String}}";
  const installerScope: BootstrapDeploymentScope = {
    ...scope,
    templateSha256: createHash("sha256").update(TEMPLATE_BODY).digest("hex"),
  };
  const installerUrl = deploymentTemplateLocation({
    account: installerScope.account,
    installId: installerScope.installId,
    stack: installerScope.stack,
    sha256: installerScope.templateSha256,
    version: installerScope.templateVersion,
    storeRegion: installerScope.homeRegion,
  }).url;
  const denied = () =>
    Promise.reject(new AwsError("cloudformation", "DescribeEvents", "client", 403, "AccessDenied", null));

  function installerFixture(
    over: {
      stackAbsent?: boolean;
      heldParameters?: { ParameterKey: string; ParameterValue: string }[];
      held?: Record<string, unknown>;
      stack?: Record<string, unknown>;
      noEventProof?: boolean;
      operationProof?: boolean;
      legacyJournal?: boolean;
      scope?: Partial<BootstrapDeploymentScope>;
      shells?: boolean;
    } = {},
  ) {
    const dir = makeTempDir("bootstrap-installer-restart-");
    const full = bootstrapChangeSetReceipts(dir);
    // A journal kept before AWS's replies were saved write-once.
    const { acknowledgeProposal: _ack, findAcknowledged: _find, ...legacy } = full;
    const journal = over.legacyJournal ? legacy : full;
    const call = vi.fn().mockResolvedValue({ Id: changeSetId, StackId: stackId });
    const held = {
      changeSetId,
      changeSetName: installerScope.name,
      stackId,
      stackName: installerScope.stack,
      description: null,
      status: "CREATE_COMPLETE",
      statusReason: null,
      executionStatus: "AVAILABLE",
      parameters: over.heldParameters ?? [{ ParameterKey: "AuthorityGeneration", ParameterValue: "01" }],
      capabilities: [] as string[],
      notificationArns: [] as string[],
      tags: [
        { Key: "product", Value: "wardensec" },
        { Key: "wardensec:install", Value: installerScope.installId },
      ],
      includeNestedStacks: false,
      ...over.held,
    };
    const reads = {
      describeStacks: vi.fn().mockImplementation(() =>
        over.stackAbsent
          ? Promise.reject(
              new StackDoesNotExist("cloudformation", "DescribeStacks", "client", 400, "ValidationError", "missing"),
            )
          : Promise.resolve({
              next: null,
              items: [{ stackId, stackStatus: "REVIEW_IN_PROGRESS", roleArn: deploy, ...over.stack }],
            }),
      ),
      describeChangeSet: vi.fn().mockResolvedValue(held),
      // The approved source can read CREATE history. The installer's session may lack that permission.
      describeStackOperations: vi.fn((_id, _cursor, proposal) => {
        if (!proposal) return Promise.resolve(firstOperation(call.mock.calls.at(-1)?.[2].ClientToken));
        return over.operationProof ? Promise.resolve(firstOperation("approved")) : denied();
      }),
      describeStackEvents: over.noEventProof
        ? vi.fn(denied)
        : vi.fn().mockResolvedValue({
            next: null,
            items: [{ stackId, clientRequestToken: "approved", timestamp: new Date(issuedAt) }],
          }),
      getTemplate: vi.fn().mockResolvedValue({ templateBody: TEMPLATE_BODY, stagesAvailable: ["Original"] }),
    };
    // The administrator's door reads every earlier shell of this stack absent.
    const shells = {
      call: vi.fn((_service: string, action: string) =>
        Promise.reject(new AwsCallError("cloudformation", action, "ValidationError", 400, "Stack does not exist")),
      ),
    };
    const make = (resumeWith: typeof journal = journal, again: Partial<BootstrapDeploymentScope> = {}) =>
      bootstrapStackOps(
        { aws: { call }, window: new WindowWorld().port() },
        { ...installerScope, ...over.scope, ...again, proposalJournal: resumeWith },
        async () => "pre_genesis",
        () => issuedAt,
        reads as never,
        over.shells ? (shells as never) : undefined,
      );
    return { call, reads, make, journal, held, dir, shells };
  }

  const acks = (dir: string) =>
    readdirSync(join(dir, "bootstrap-change-sets")).filter((file) => file.endsWith(".proposal-ack.json"));
  const actions = (f: { call: { mock: { calls: unknown[][] } } }, from: number) =>
    f.call.mock.calls.slice(from).map(([, action]) => action);

  const approved = { ...request, TemplateURL: installerUrl, ClientToken: "approved" };

  it("continues an accepted CREATE from installer-readable evidence, with no second send", async () => {
    const f = installerFixture();
    await f.make().createChangeSet(approved, scope.region);
    const sends = f.call.mock.calls.length;
    const resumed = f.make();
    await expect(resumed.createChangeSet(approved, scope.region)).resolves.toEqual({
      id: changeSetId,
      stackId,
      clientToken: "approved",
    });
    expect(f.call.mock.calls).toHaveLength(sends);
  });

  it("resends the saved request once with its token when the stack provably never landed", async () => {
    const f = installerFixture({ stackAbsent: true });
    f.reads.describeStackOperations.mockResolvedValue(firstOperation(null));
    // First session dies after claiming the proposal, before its send can land.
    f.call.mockRejectedValueOnce(new Error("Process exited"));
    await expect(f.make().createChangeSet(approved, scope.region)).rejects.toThrow("Process exited");
    const sends = f.call.mock.calls.length;
    await expect(f.make().createChangeSet(approved, scope.region)).resolves.toEqual({
      id: changeSetId,
      stackId,
      clientToken: "approved",
    });
    const resent = f.call.mock.calls.slice(sends);
    expect(resent).toHaveLength(1);
    expect(resent[0]?.[1]).toBe("CreateChangeSet");
    observeCreate("Saved CREATE replay", resent[0]?.[2]);
    expect((resent[0]?.[2] as { ClientToken?: string } | undefined)?.ClientToken).toBe("approved");
  });

  const refusalRows: [string, { held?: Record<string, unknown>; stack?: Record<string, unknown> }][] = [
    ["a FAILED change set", { held: { status: "FAILED", executionStatus: "UNAVAILABLE" } }],
    ["an EXECUTE_COMPLETE change set", { held: { executionStatus: "EXECUTE_COMPLETE" } }],
    ["an EXECUTE_IN_PROGRESS change set", { held: { executionStatus: "EXECUTE_IN_PROGRESS" } }],
    ["an EXECUTE_FAILED change set", { held: { executionStatus: "EXECUTE_FAILED" } }],
    ["an OBSOLETE change set", { held: { executionStatus: "OBSOLETE" } }],
    ["a complete change set that cannot run", { held: { executionStatus: "UNAVAILABLE" } }],
    ["a stack that is no longer the review shell", { stack: { stackStatus: "ROLLBACK_COMPLETE" } }],
    ["another stack role", { stack: { roleArn: `arn:aws:iam::${scope.account}:role/Other` } }],
    ["no stack role", { stack: { roleArn: undefined } }],
    ["a missing tag", { held: { tags: [{ Key: "product", Value: "wardensec" }] } }],
    [
      "an extra tag",
      {
        held: {
          tags: [
            { Key: "product", Value: "wardensec" },
            { Key: "wardensec:install", Value: installerScope.installId },
            { Key: "extra", Value: "x" },
          ],
        },
      },
    ],
    ["another description", { held: { description: "another plan" } }],
    ["other capabilities", { held: { capabilities: ["CAPABILITY_IAM"] } }],
    ["a notification target", { held: { notificationArns: [`arn:aws:sns:${scope.region}:${scope.account}:other`] } }],
    ["nested stacks", { held: { includeNestedStacks: true } }],
    ["imported resources", { held: { importExistingResources: true } }],
    ["a DELETE failure mode", { held: { onStackFailure: "DELETE" } }],
    ["a DO_NOTHING failure mode", { held: { onStackFailure: "DO_NOTHING" } }],
  ];

  // Neither event read proves anything here, so the kept reply is the only way the held change set is accepted.
  it.each(refusalRows)("stops unknown with no send for an acknowledged reply and %s", async (_, over) => {
    const f = installerFixture({ ...over, noEventProof: true });
    await f.make().createChangeSet(approved, scope.region);
    const sends = f.call.mock.calls.length;
    await expect(f.make().createChangeSet(approved, scope.region)).rejects.toMatchObject({
      code: "CFN_OUTCOME_UNKNOWN",
    });
    expect(f.call.mock.calls).toHaveLength(sends);
  });

  // The event history would prove the request here: a failed check of the kept reply still decides.
  it.each(refusalRows)(
    "stops unknown and never executes for an acknowledged reply and %s, though events prove the request",
    async (_, over) => {
      const f = installerFixture({ ...over, operationProof: true });
      await f.make().createChangeSet(approved, scope.region);
      const sends = f.call.mock.calls.length;
      const resumed = f.make();
      await expect(resumed.createChangeSet(approved, scope.region)).rejects.toMatchObject({
        code: "CFN_OUTCOME_UNKNOWN",
      });
      await expect(
        resumed.executeChangeSet({ changeSetId, stackId, clientToken: "approved", region: scope.region }),
      ).rejects.toMatchObject({ code: "BOOTSTRAP_CHANGE_SET_ORIGIN_UNREAD" });
      expect(actions(f, sends)).toEqual([]);
    },
  );

  it.each([
    ["another stack role", { roleArn: `arn:aws:iam::${scope.account}:role/Other` }],
    ["no stack role", { roleArn: undefined }],
  ])("refuses to execute an adopted change set once the stack reads %s", async (_, stack) => {
    const f = installerFixture({ operationProof: true });
    await f.make().createChangeSet(approved, scope.region);
    const sends = f.call.mock.calls.length;
    const resumed = f.make();
    await expect(resumed.createChangeSet(approved, scope.region)).resolves.toMatchObject({ id: changeSetId });
    f.reads.describeStacks.mockResolvedValue({
      next: null,
      items: [{ stackId, stackStatus: "REVIEW_IN_PROGRESS", ...stack }],
    });
    await expect(
      resumed.executeChangeSet({ changeSetId, stackId, clientToken: "approved", region: scope.region }),
    ).rejects.toMatchObject({ code: "BOOTSTRAP_STACK_CHANGED" });
    expect(actions(f, sends)).toEqual([]);
  });

  it("never creates again when the shell of a kept reply reads absent", async () => {
    const f = installerFixture({ stackAbsent: true, noEventProof: true });
    await f.make().createChangeSet(approved, scope.region);
    expect(f.journal.find(scope.stack, scope.name, "approved")).toMatchObject({ changeSetId, stackId });
    const sends = f.call.mock.calls.length;
    await expect(f.make().createChangeSet(approved, scope.region)).rejects.toMatchObject({
      code: "CFN_OUTCOME_UNKNOWN",
    });
    expect(actions(f, sends)).toEqual([]);
    expect(f.journal.find(scope.stack, scope.name, "approved")).toMatchObject({ changeSetId, stackId });
    expect(acks(f.dir)).toHaveLength(1);
  });

  it("never takes a second reply over the kept one", async () => {
    const f = installerFixture({ stackAbsent: true, noEventProof: true });
    await f.make().createChangeSet(approved, scope.region);
    const kept = () => acks(f.dir).map((file) => readFileSync(join(f.dir, "bootstrap-change-sets", file), "utf8"));
    const first = kept();
    const sends = f.call.mock.calls.length;
    const other = "1a2b3c4d-5e6f-7081-92a3-b4c5d6e7f809";
    f.call.mockResolvedValueOnce({ Id: changeSetId.replace(id, other), StackId: stackId.replace(id, other) });
    await expect(f.make().createChangeSet(approved, scope.region)).rejects.toMatchObject({
      code: "CFN_OUTCOME_UNKNOWN",
    });
    expect(actions(f, sends)).toEqual([]);
    expect(f.journal.find(scope.stack, scope.name, "approved")).toMatchObject({ changeSetId, stackId });
    expect(kept()).toEqual(first);
    expect(first).toHaveLength(1);
  });

  it("never resends a request whose reply only the older receipt kept", async () => {
    const f = installerFixture({ stackAbsent: true, noEventProof: true, legacyJournal: true });
    await f.make().createChangeSet(approved, scope.region);
    const sends = f.call.mock.calls.length;
    await expect(f.make().createChangeSet(approved, scope.region)).rejects.toMatchObject({
      code: "CFN_OUTCOME_UNKNOWN",
    });
    expect(actions(f, sends)).toEqual([]);
  });

  it.each([
    ["its shell reads absent", { stackAbsent: true, noEventProof: true }],
    ["events prove a failed change set", { operationProof: true, held: { status: "FAILED" } }],
  ])("treats a kept reply it cannot read as unread, never as absent, when %s", async (_, over) => {
    const f = installerFixture(over);
    await f.make().createChangeSet(approved, scope.region);
    writeFileSync(join(f.dir, "bootstrap-change-sets", acks(f.dir)[0] ?? ""), "{");
    const sends = f.call.mock.calls.length;
    await expect(f.make().createChangeSet(approved, scope.region)).rejects.toMatchObject({
      code: "CFN_OUTCOME_UNKNOWN",
    });
    expect(actions(f, sends)).toEqual([]);
  });

  const productTwice = {
    tags: [
      { Key: "product", Value: "wardensec" },
      { Key: "product", Value: "wardensec" },
    ],
  };
  const capabilities = ["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"];
  it.each([
    ["a repeated tag in place of the install tag", { held: productTwice }, approved],
    [
      "a repeated capability",
      { held: { capabilities: ["CAPABILITY_IAM", "CAPABILITY_IAM"] } },
      { ...approved, Capabilities: capabilities },
    ],
  ])("refuses a held change set with %s", async (_, over, sent) => {
    for (const journal of [{ noEventProof: true }, { legacyJournal: true }]) {
      const f = installerFixture({ ...over, ...journal });
      await f.make().createChangeSet(sent, scope.region);
      const sends = f.call.mock.calls.length;
      await expect(f.make().createChangeSet(sent, scope.region)).rejects.toMatchObject({
        code: "CFN_OUTCOME_UNKNOWN",
      });
      expect(actions(f, sends)).toEqual([]);
    }
  });

  it("accepts tags and capabilities read back in another order", async () => {
    const held = {
      tags: [
        { Key: "wardensec:install", Value: installerScope.installId },
        { Key: "product", Value: "wardensec" },
      ],
      capabilities: [...capabilities].reverse(),
    };
    const sent = { ...approved, Capabilities: capabilities };
    for (const journal of [{ noEventProof: true }, { legacyJournal: true }]) {
      const f = installerFixture({ held, ...journal });
      await f.make().createChangeSet(sent, scope.region);
      const sends = f.call.mock.calls.length;
      await expect(f.make().createChangeSet(sent, scope.region)).resolves.toMatchObject({ id: changeSetId });
      expect(actions(f, sends)).toEqual([]);
    }
  });

  it("accepts an acknowledged reply whose change set reads ROLLBACK on failure and imports nothing", async () => {
    const f = installerFixture({
      held: { onStackFailure: "ROLLBACK", importExistingResources: false },
      noEventProof: true,
    });
    await f.make().createChangeSet(approved, scope.region);
    const sends = f.call.mock.calls.length;
    await expect(f.make().createChangeSet(approved, scope.region)).resolves.toEqual({
      id: changeSetId,
      stackId,
      clientToken: "approved",
    });
    expect(f.call.mock.calls).toHaveLength(sends);
  });

  it.each(["CREATE_PENDING", "CREATE_IN_PROGRESS"])(
    "accepts an acknowledged %s change set, then executes it once it reads AVAILABLE",
    async (status) => {
      const f = installerFixture({ held: { status, executionStatus: "UNAVAILABLE" }, noEventProof: true });
      await f.make().createChangeSet(approved, scope.region);
      const sends = f.call.mock.calls.length;
      const resumed = f.make();
      await expect(resumed.createChangeSet(approved, scope.region)).resolves.toEqual({
        id: changeSetId,
        stackId,
        clientToken: "approved",
      });
      expect(f.call.mock.calls).toHaveLength(sends);
      const target = { changeSetId, stackId, clientToken: "approved", region: scope.region };
      await expect(resumed.executeChangeSet(target)).rejects.toMatchObject({ code: "BOOTSTRAP_CHANGE_SET_UNREAD" });
      expect(f.call.mock.calls).toHaveLength(sends);
      f.reads.describeChangeSet.mockResolvedValue({
        ...f.held,
        status: "CREATE_COMPLETE",
        executionStatus: "AVAILABLE",
      });
      f.reads.describeStacks.mockResolvedValue({
        next: null,
        items: [{ stackId, stackStatus: "REVIEW_IN_PROGRESS", roleArn: deploy }],
      });
      await resumed.executeChangeSet(target);
      const executed = f.call.mock.calls.slice(sends);
      expect(executed.map(([, action, input]) => [action, input])).toEqual([
        ["ExecuteChangeSet", { ChangeSetName: changeSetId, StackName: stackId, ClientRequestToken: "approved" }],
      ]);
    },
  );

  it("still stops unknown when the held change set differs from the saved request", async () => {
    const f = installerFixture({ heldParameters: [{ ParameterKey: "AuthorityGeneration", ParameterValue: "02" }] });
    await f.make().createChangeSet(approved, scope.region);
    const sends = f.call.mock.calls.length;
    await expect(f.make().createChangeSet(approved, scope.region)).rejects.toMatchObject({
      code: "CFN_OUTCOME_UNKNOWN",
    });
    expect(f.call.mock.calls).toHaveLength(sends);
  });

  type Installer = ReturnType<typeof installerFixture>;
  const execute = (ops: ReturnType<Installer["make"]>) =>
    ops.executeChangeSet({ changeSetId, stackId, clientToken: "approved", region: scope.region });
  const settled = <T>(work: Promise<T>) =>
    work.then(
      (value) => ({ value }),
      (error: unknown) => ({ error }),
    );
  const unknownBecause = (message: string) => ({
    error: { code: "CFN_OUTCOME_UNKNOWN", cause: expect.objectContaining({ message }) },
  });

  // A reply that only the older stack/name/token receipt names, and the journal the next session reads it with.
  const olderReceiptOnly: [string, { legacyJournal?: boolean }, (f: Installer) => Installer["journal"]][] = [
    ["the older writer", { legacyJournal: true }, (f) => f.journal],
    ["the older writer, read by a current reader", { legacyJournal: true }, (f) => bootstrapChangeSetReceipts(f.dir)],
    [
      "a current reader whose kept reply file is unavailable",
      {},
      (f) => {
        for (const file of acks(f.dir)) renameSync(join(f.dir, "bootstrap-change-sets", file), join(f.dir, file));
        return f.journal;
      },
    ],
  ];

  it.each(olderReceiptOnly)(
    "never adopts or executes a CREATE whose stack left review when %s kept its reply",
    async (_, journal, reopen) => {
      const f = installerFixture({ ...journal, stack: { stackStatus: "ROLLBACK_COMPLETE" } });
      await f.make().createChangeSet(approved, scope.region);
      expect(f.journal.find(scope.stack, scope.name, "approved")).toMatchObject({ changeSetId, stackId });
      const resumeWith = reopen(f);
      expect(acks(f.dir)).toEqual([]);
      const sends = f.call.mock.calls.length;
      const resumed = f.make(resumeWith);
      const adoption = await settled(resumed.createChangeSet(approved, scope.region));
      const executed = await settled(execute(resumed));
      expect(actions(f, sends)).toEqual([]);
      expect(executed).toMatchObject({ error: { code: "BOOTSTRAP_CHANGE_SET_ORIGIN_UNREAD" } });
      expect(adoption).toMatchObject(unknownBecause("the acknowledged stack is not the review shell"));
    },
  );

  it.each(olderReceiptOnly)(
    "adopts a reply %s kept once its review shell and change set read back, and executes it once",
    async (_, journal, reopen) => {
      const f = installerFixture(journal);
      await f.make().createChangeSet(approved, scope.region);
      const resumeWith = reopen(f);
      const sends = f.call.mock.calls.length;
      const resumed = f.make(resumeWith);
      await expect(resumed.createChangeSet(approved, scope.region)).resolves.toEqual({
        id: changeSetId,
        stackId,
        clientToken: "approved",
      });
      await execute(resumed);
      expect(f.call.mock.calls.slice(sends).map(([, action, input]) => [action, input])).toEqual([
        ["ExecuteChangeSet", { ChangeSetName: changeSetId, StackName: stackId, ClientRequestToken: "approved" }],
      ]);
    },
  );

  it.each(olderReceiptOnly)(
    "refuses to execute a reply %s kept once its adopted stack reads no role",
    async (_, journal, reopen) => {
      const f = installerFixture(journal);
      await f.make().createChangeSet(approved, scope.region);
      const sends = f.call.mock.calls.length;
      const resumed = f.make(reopen(f));
      await expect(resumed.createChangeSet(approved, scope.region)).resolves.toMatchObject({ id: changeSetId });
      f.reads.describeStacks.mockResolvedValue({ next: null, items: [{ stackId, stackStatus: "REVIEW_IN_PROGRESS" }] });
      await expect(execute(resumed)).rejects.toMatchObject({ code: "BOOTSTRAP_STACK_CHANGED" });
      expect(actions(f, sends)).toEqual([]);
    },
  );

  const otherChangeSetId = changeSetId.replace(id, "1a2b3c4d-5e6f-7081-92a3-b4c5d6e7f809");
  it.each([
    [
      "another stack role",
      { stack: { roleArn: `arn:aws:iam::${scope.account}:role/Other` } },
      "the acknowledged stack is not under the approved role",
    ],
    ["no stack role", { stack: { roleArn: undefined } }, "the acknowledged stack is not under the approved role"],
    [
      "another change set id",
      { held: { changeSetId: otherChangeSetId } },
      "the change set read back is not the acknowledged one",
    ],
  ])("refuses with nothing executed a reply only the older receipt names, with %s", async (_, over, cause) => {
    for (const [, journal, reopen] of olderReceiptOnly) {
      const f = installerFixture({ ...over, ...journal });
      await f.make().createChangeSet(approved, scope.region);
      const sends = f.call.mock.calls.length;
      const resumed = f.make(reopen(f));
      const adoption = await settled(resumed.createChangeSet(approved, scope.region));
      const executed = await settled(execute(resumed));
      expect(actions(f, sends)).toEqual([]);
      expect(executed).toMatchObject({ error: { code: "BOOTSTRAP_CHANGE_SET_ORIGIN_UNREAD" } });
      expect(adoption).toMatchObject(unknownBecause(cause));
    }
  });

  it.each([
    ["a kept reply on resume", true],
    ["its own fresh reply", false],
  ])("refuses to execute a CREATE whose stack has left review, taken from %s", async (_, resume) => {
    const f = installerFixture();
    const first = f.make();
    await first.createChangeSet(approved, scope.region);
    const ops = resume ? f.make() : first;
    if (resume) await expect(ops.createChangeSet(approved, scope.region)).resolves.toMatchObject({ id: changeSetId });
    const sends = f.call.mock.calls.length;
    f.reads.describeStacks.mockResolvedValue({
      next: null,
      items: [{ stackId, stackStatus: "ROLLBACK_COMPLETE", roleArn: deploy }],
    });
    await expect(execute(ops)).rejects.toMatchObject({ code: "BOOTSTRAP_STACK_CHANGED" });
    expect(actions(f, sends)).toEqual([]);
  });

  const journalBytes = (dir: string) => {
    const parent = join(dir, "bootstrap-change-sets");
    return readdirSync(parent)
      .sort()
      .map((file) => [file, readFileSync(join(parent, file), "utf8")]);
  };
  const tokens = (...supplied: string[]) => ({ walkProof: vi.fn(), newToken: () => supplied.shift() ?? "spent" });
  it.each([
    ["the same token", () => ({}), false, "a reply to this attempt is kept without its saved request"],
    [
      "a new token from its supplier",
      () => ({ scope: tokens("approved", "later") }),
      false,
      "a reply to this attempt is kept without its saved request",
    ],
    ["an unreadable kept reply", () => ({}), true, "the saved reply to this attempt could not be read"],
  ])(
    "refuses unknown with no send and an untouched journal when the saved request is gone but its reply is kept, with %s",
    async (_, over, unreadable, cause) => {
      const f = installerFixture({ stackAbsent: true, noEventProof: true, shells: true, ...over() });
      await expect(f.make().createChangeSet(approved, scope.region)).resolves.toMatchObject({
        id: changeSetId,
        stackId,
      });
      const parent = join(f.dir, "bootstrap-change-sets");
      const intents = readdirSync(parent).filter((file) => file.endsWith(".proposal-intent.json"));
      expect(intents).toHaveLength(1);
      renameSync(join(parent, intents[0] ?? ""), join(f.dir, "proposal-intent.aside"));
      expect(acks(f.dir)).toHaveLength(1);
      expect(f.journal.find(scope.stack, scope.name, "approved")).toMatchObject({ changeSetId, stackId });
      if (unreadable) writeFileSync(join(parent, acks(f.dir)[0] ?? ""), "{");
      const before = journalBytes(f.dir);
      const sends = f.call.mock.calls.length;
      f.shells.call.mockClear();
      const resumed = await settled(f.make().createChangeSet(approved, scope.region));
      expect(actions(f, sends)).toEqual([]);
      expect(f.shells.call).not.toHaveBeenCalled();
      expect(journalBytes(f.dir)).toEqual(before);
      expect(resumed).toMatchObject(unknownBecause(cause));
    },
  );

  it.each([
    ["the current writer", {}],
    ["the older writer", { legacyJournal: true }],
  ])(
    "opens the next attempt once %s kept the reply of an attempt its acknowledged cleanup retired",
    async (_, journal) => {
      const f = installerFixture(journal);
      await f.make().createChangeSet(approved, scope.region);
      expect(f.journal.find(scope.stack, scope.name, "approved")).toMatchObject({ changeSetId, stackId });
      f.journal.recordIntent?.({
        ...bootstrapMutationReceipt(installerScope, "DeleteChangeSet", {
          ChangeSetName: changeSetId,
          StackName: stackId,
        }),
        terminalCleanup: true,
        outcome: "acknowledged",
      });
      const sends = f.call.mock.calls.length;
      const next = f.make(f.journal, { hasMutationReceipt: (receipt) => f.journal.hasIntent?.(receipt) === true });
      await expect(next.createChangeSet(approved, scope.region)).resolves.toEqual({ id: changeSetId, stackId });
      expect(f.call.mock.calls.slice(sends).map(([, action, input]) => [action, input.ClientToken])).toEqual([
        ["CreateChangeSet", "approved"],
      ]);
    },
  );

  const kept = "a reply to this attempt is kept without its saved request";
  const absent = { stackAbsent: true, noEventProof: true };
  const receiptFiles = (dir: string) =>
    readdirSync(join(dir, "bootstrap-change-sets")).filter((file) => /^[0-9a-f]{64}\.json$/.test(file));
  it.each([
    ["the older writer, its stack absent", () => ({ legacyJournal: true, ...absent }), false, false, kept],
    ["the current writer, its write-once reply moved aside too", () => absent, true, false, kept],
    ["the older writer, its review shell present", () => ({ legacyJournal: true }), false, false, kept],
    [
      "the older writer, with a new token from its supplier",
      () => ({ legacyJournal: true, ...absent, scope: tokens("approved", "later") }),
      false,
      false,
      kept,
    ],
    [
      "the older writer, its receipt unreadable",
      () => ({ legacyJournal: true, ...absent }),
      false,
      true,
      "the saved reply to this attempt could not be read",
    ],
  ])(
    "refuses unknown with no send and an untouched journal when only the older receipt keeps the reply of a lost request: %s",
    async (_, over, ackAside, unreadable, cause) => {
      const f = installerFixture({ ...over(), shells: true });
      await expect(f.make().createChangeSet(approved, scope.region)).resolves.toMatchObject({
        id: changeSetId,
        stackId,
      });
      const parent = join(f.dir, "bootstrap-change-sets");
      const aside = readdirSync(parent).filter(
        (file) => file.endsWith(".proposal-intent.json") || (ackAside && file.endsWith(".proposal-ack.json")),
      );
      expect(aside).toHaveLength(ackAside ? 2 : 1);
      for (const file of aside) renameSync(join(parent, file), join(f.dir, file));
      expect(acks(f.dir)).toEqual([]);
      expect(f.journal.find(scope.stack, scope.name, "approved")).toMatchObject({ changeSetId, stackId });
      expect(receiptFiles(f.dir)).toHaveLength(1);
      if (unreadable) writeFileSync(join(parent, receiptFiles(f.dir)[0] ?? ""), "{");
      const before = journalBytes(f.dir);
      const sends = f.call.mock.calls.length;
      f.shells.call.mockClear();
      const resumed = await settled(f.make().createChangeSet(approved, scope.region));
      expect(actions(f, sends)).toEqual([]);
      expect(f.shells.call).not.toHaveBeenCalled();
      expect(journalBytes(f.dir)).toEqual(before);
      expect(resumed).toMatchObject(unknownBecause(cause));
    },
  );

  /** Moves aside the files a session kept that `pick` names, so a later session finds its kept reply alone. */
  const setAside = (dir: string, pick: (file: string) => boolean) => {
    const parent = join(dir, "bootstrap-change-sets");
    const aside = readdirSync(parent).filter(pick);
    for (const file of aside) renameSync(join(parent, file), join(dir, file));
    return aside;
  };
  const lostRequest = (ackAside: boolean) => (file: string) =>
    file.endsWith(".proposal-intent.json") || (ackAside && file.endsWith(".proposal-ack.json"));
  const updateOf = (supplied: ReturnType<typeof tokens>) => ({
    stack: { stackStatus: "CREATE_COMPLETE" },
    scope: { plannedStackId: stackId, changeSetType: "UPDATE" as const, ...supplied },
  });
  it.each([
    ["the older writer, its stack absent", () => ({ legacyJournal: true, ...absent }), false, false],
    ["the older writer, its review shell present", () => ({ legacyJournal: true }), false, false],
    ["the current writer, its write-once reply moved aside too", () => absent, true, false],
    ["the older writer, for an UPDATE", () => ({ legacyJournal: true }), false, true],
    ["the current writer, for an UPDATE, its write-once reply moved aside too", () => ({}), true, true],
  ])(
    "refuses unknown with no send when a drawn token's reply is kept but its saved request is gone: %s",
    async (_, over, ackAside, update) => {
      const supplied = tokens("drawn-1", "drawn-2");
      const f = installerFixture({ ...over(), shells: true, ...(update ? updateOf(supplied) : { scope: supplied }) });
      const sent = update ? { ...approved, ChangeSetType: "UPDATE" } : approved;
      await expect(f.make().createChangeSet(sent, scope.region)).resolves.toMatchObject({ id: changeSetId, stackId });
      expect(f.call.mock.calls.map(([, , input]) => input.ClientToken)).toEqual(["drawn-1"]);
      expect(setAside(f.dir, lostRequest(ackAside))).toHaveLength(ackAside ? 2 : 1);
      expect(acks(f.dir)).toEqual([]);
      expect(f.journal.find(scope.stack, scope.name, "drawn-1")).toMatchObject({ changeSetId, stackId });
      const before = journalBytes(f.dir);
      const sends = f.call.mock.calls.length;
      f.shells.call.mockClear();
      const resumed = await settled(f.make().createChangeSet(sent, scope.region));
      expect(actions(f, sends)).toEqual([]);
      expect(f.shells.call).not.toHaveBeenCalled();
      expect(journalBytes(f.dir)).toEqual(before);
      expect(resumed).toMatchObject(unknownBecause(kept));
    },
  );

  it.each([
    ["the older writer", { legacyJournal: true }, false],
    ["the current writer, its write-once reply moved aside too", {}, true],
  ])(
    "refuses unknown with no send when a later attempt under a refused send's token kept its reply without its saved request: %s",
    async (_, journal, ackAside) => {
      const f = installerFixture({ ...journal, ...absent });
      const receipts: Partial<BootstrapDeploymentScope> = {
        hasMutationReceipt: (receipt) => f.journal.hasIntent?.(receipt) === true,
        acknowledgeMutation: (receipt) => void f.journal.recordIntent?.({ ...receipt, outcome: "acknowledged" }),
      };
      f.call.mockRejectedValueOnce(new AwsCallError("cloudformation", "CreateChangeSet", "ValidationError", 400));
      await expect(f.make(f.journal, receipts).createChangeSet(approved, scope.region)).rejects.toMatchObject({
        code: "ValidationError",
      });
      const parent = join(f.dir, "bootstrap-change-sets");
      const refused = new Set(readdirSync(parent));
      await expect(f.make(f.journal, receipts).createChangeSet(approved, scope.region)).resolves.toEqual({
        id: changeSetId,
        stackId,
      });
      expect(f.journal.find(scope.stack, scope.name, "approved")).toMatchObject({ changeSetId, stackId });
      const later = lostRequest(ackAside);
      expect(setAside(f.dir, (file) => !refused.has(file) && later(file))).toHaveLength(ackAside ? 2 : 1);
      expect(acks(f.dir)).toEqual([]);
      const before = journalBytes(f.dir);
      const sends = f.call.mock.calls.length;
      expect(sends).toBe(2);
      const resumed = await settled(f.make(f.journal, receipts).createChangeSet(approved, scope.region));
      expect(actions(f, sends)).toEqual([]);
      expect(journalBytes(f.dir)).toEqual(before);
      expect(resumed).toMatchObject(unknownBecause(kept));
    },
  );

  it.each([
    ["the older writer, its stack absent", { legacyJournal: true, ...absent }],
    ["the older writer, its review shell present", { legacyJournal: true }],
    ["the current writer, its review shell present", {}],
  ])(
    "stops unknown with nothing sent when the older receipt of a saved request cannot be read: %s",
    async (_, over) => {
      const f = installerFixture(over);
      await f.make().createChangeSet(approved, scope.region);
      expect(receiptFiles(f.dir)).toHaveLength(1);
      writeFileSync(join(f.dir, "bootstrap-change-sets", receiptFiles(f.dir)[0] ?? ""), "{");
      const before = journalBytes(f.dir);
      const sends = f.call.mock.calls.length;
      const resumed = await settled(f.make().createChangeSet(approved, scope.region));
      expect(actions(f, sends)).toEqual([]);
      expect(journalBytes(f.dir)).toEqual(before);
      expect(resumed).toMatchObject(unknownBecause("the saved reply to this request could not be read"));
    },
  );
});

it("keeps the launcher role and source identity when A02 continues in process", async () => {
  const arn = `arn:aws:sts::${scope.account}:assumed-role/Admin/setup-owner`;
  const name = `wardensec-install-${issuedAt / 1000}`;
  const expected = `arn:aws:sts::${scope.account}:assumed-role/Wardensec-Installer/${name}`;
  const reply = {
    AssumedRoleUser: { Arn: expected },
    Credentials: {
      AccessKeyId: "unused-in-test",
      SecretAccessKey: "unused-in-test",
      SessionToken: "unused-in-test",
      Expiration: new Date(scope.session.deadline),
    },
  };
  const call = vi
    .fn()
    .mockRejectedValueOnce(new AwsCallError("sts", "AssumeRole", "AccessDenied", 403))
    .mockResolvedValue(reply);
  const source = { aws: { call }, window: new WindowWorld().port(), issuedAt, expiresAt: scope.session.deadline };
  const issued = await assumeSetupInstaller(source, arn, scope.account, issuedAt, scope.session.deadline);
  expect(issued.expected).toBe(expected);
  const request = {
    RoleArn: `arn:aws:iam::${scope.account}:role/Wardensec-Installer`,
    RoleSessionName: name,
    DurationSeconds: windowMs / 1000,
  };
  expect(call.mock.calls.map((args) => args.slice(0, 3))).toEqual([
    ["sts", "AssumeRole", request],
    ["sts", "AssumeRole", { ...request, SourceIdentity: "setup-owner" }],
  ]);
  call.mockResolvedValue({ ...reply, AssumedRoleUser: { Arn: arn } });
  await expect(assumeSetupInstaller(source, arn, scope.account, issuedAt, null)).rejects.toThrow(
    "could not be verified",
  );
  await expect(assumeSetupInstaller(source, arn, scope.account, source.expiresAt, null)).rejects.toThrow("expired");
  expect(call).toHaveBeenCalledTimes(3);
});

it.each(["empty", "untokened", "AccessDenied", "AccessDeniedException"])(
  "accepts a matching fresh CREATE reply with %s history",
  async (history) => {
    const f = retryFixture();
    const read = f.reads.describeStackOperations;
    if (history === "empty") read.mockResolvedValue({ items: [], next: null });
    else if (history === "untokened") read.mockResolvedValue(firstOperation(null));
    else if (history === "AccessDeniedException")
      read.mockRejectedValue(new AwsError("cloudformation", "DescribeEvents", "client", 400, history, null));
    else read.mockRejectedValue(new AwsError("cloudformation", "DescribeEvents", "denied", 403, history, null));
    await expect(f.make().createChangeSet({ ...request, ClientToken: "approved" }, scope.region)).resolves.toEqual({
      id: changeSetId,
      stackId,
    });
    expect(read).toHaveBeenCalledWith(stackId, null);
  },
);

it.each([
  new Error("AccessDenied"),
  new TransportError("network", "connection interrupted"),
  new AwsError("cloudformation", "DescribeEvents", "server", 500, "AccessDenied", null),
  new AwsError("cloudformation", "DescribeEvents", "throttled", 429, "Throttling", null),
  new AwsError("cloudformation", "DescribeEvents", "denied", 403, "ExpiredToken", null),
  new AwsError("cloudformation", "DescribeStacks", "denied", 403, "AccessDenied", null),
  new AwsError("sts", "AssumeRole", "denied", 403, "AccessDeniedException", null),
])("propagates an unexpected origin read failure on a fresh CREATE (%s)", async (error) => {
  const f = retryFixture();
  const ops = f.make();
  f.reads.describeStackOperations.mockRejectedValue(error);
  await expect(ops.createChangeSet({ ...request, ClientToken: "approved" }, scope.region)).rejects.toBe(error);
  await expect(ops.executeChangeSet({ ...f.target, clientToken: "approved" })).rejects.toMatchObject({
    code: "BOOTSTRAP_CHANGE_SET_ORIGIN_UNREAD",
  });
  expect(f.call.mock.calls.map(([, action]) => action)).toEqual(["CreateChangeSet"]);
});

it("refuses a fresh CREATE with a different first token", async () => {
  const f = retryFixture();
  const ops = f.make();
  await expect(ops.createChangeSet({ ...request, ClientToken: "other" }, scope.region)).rejects.toMatchObject({
    code: "BOOTSTRAP_CREATE_ORIGIN_CHANGED",
  });
  await expect(ops.executeChangeSet({ ...f.target, clientToken: "other" })).rejects.toMatchObject({
    code: "BOOTSTRAP_CHANGE_SET_ORIGIN_UNREAD",
  });
  expect(f.call.mock.calls.map(([, action]) => action)).toEqual(["CreateChangeSet"]);
});

it("refuses a vacant create without an origin reader before any send", async () => {
  const call = vi.fn();
  const ops = bootstrapStackOps(
    { aws: { call }, window: new WindowWorld().port() },
    scope,
    () => Promise.resolve("pre_genesis"),
    () => issuedAt,
  );
  await expect(ops.createChangeSet({ ...request, ClientToken: "approved" }, scope.region)).rejects.toMatchObject({
    code: "BOOTSTRAP_CHANGE_SET_ORIGIN_UNREAD",
  });
  expect(call).not.toHaveBeenCalled();
});

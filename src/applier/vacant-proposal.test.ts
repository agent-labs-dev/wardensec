import { createHash } from "node:crypto";
import { expect, it, vi } from "vitest";
import { AwsError, TransportError } from "../awslite/http.js";
import { cloudFormationClient } from "../awslite/svc/cloudformation.js";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import { observeCreate } from "../setup/__fixtures__/observe-update.js";
import { CREDS, REGION, xmlAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { applyVerifiedStack, type StackArtifact, type StackWriter } from "./stack.js";
import { startingStateSha256 } from "./starting-state.js";
import { reconcileVacantChangeSet, vacantChangeSetWriter } from "./vacant-proposal.js";

it("records the vacant-stack proposal and submits its CREATE at the CloudFormation transport", async () => {
  const stack = "wardensec-defend";
  const proposed = `wd-applier-${"1".repeat(16)}-${"2".repeat(32)}`;
  const arn = `arn:aws:cloudformation:${REGION}:${"1".repeat(12)}`;
  const uid = "00000000-0000-4000-8000-000000000001";
  const changeId = `${arn}:changeSet/${proposed}/${uid}`;
  const stackId = `${arn}:stack/${stack}/${uid}`;
  const record = vi.fn((_receipt: Buffer) => Promise.resolve());
  const sent: URLSearchParams[] = [];
  const cfn = cloudFormationClient({
    region: REGION,
    credentials: () => CREDS,
    transport: (wire) => {
      expect(record.mock.calls[0]?.[0]).toEqual(Buffer.from(`${proposed}\n${JSON.stringify(request)}`));
      sent.push(new URLSearchParams(Buffer.from(wire.body).toString("utf8")));
      return Promise.resolve(
        xmlAnswer(
          `<CreateChangeSetResponse xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/"><CreateChangeSetResult><Id>${changeId}</Id><StackId>${stackId}</StackId></CreateChangeSetResult></CreateChangeSetResponse>`,
        ),
      );
    },
  });
  const recover = vi.fn().mockResolvedValue({ id: changeId, stackId });
  const submit = vacantChangeSetWriter(cfn, null, record, recover);
  const request = {
    StackName: stack,
    ChangeSetName: proposed,
    ChangeSetType: "CREATE",
    ClientToken: proposed,
    RoleARN: `arn:aws:iam::${"1".repeat(12)}:role/Wardensec-Deploy`,
    Capabilities: ["CAPABILITY_NAMED_IAM"],
    Tags: [{ Key: "wardensec:install", Value: "abcdefgh" }],
    Parameters: [{ ParameterKey: "InstallId", ParameterValue: "abcdefgh" }],
    Description: "Reviewed vacant deployment",
    IncludeNestedStacks: false,
    TemplateURL: "https://example.test/deployment-template.yaml",
  } as const;
  await expect(submit({ ...request, ChangeSetType: "UPDATE" })).rejects.toThrow("vacant proposal no longer matches");
  const prior = vacantChangeSetWriter(cfn, Buffer.from(proposed), record, recover);
  await expect(prior({ ...request, ChangeSetName: "changed-name" })).rejects.toThrow(
    "vacant proposal no longer matches",
  );
  expect(record).not.toHaveBeenCalled();
  expect(sent).toEqual([]);
  await expect(submit(request)).resolves.toEqual({ id: changeId, stackId });
  expect(sent).toHaveLength(1);
  observeCreate("Signed vacant-stack creation", sent[0]);
  const receipt = record.mock.calls[0]?.[0];
  if (!receipt) throw new Error("The request was not recorded.");
  const resumed = vacantChangeSetWriter(cfn, receipt, record, recover);
  await expect(resumed({ ...request, Description: "Changed request" })).rejects.toThrow(
    "vacant proposal no longer matches",
  );
  await expect(resumed(request)).resolves.toEqual({ id: changeId, stackId });
  expect(recover).toHaveBeenCalledExactlyOnceWith(request);
  expect(sent).toHaveLength(1);
});

it("resumes a signed create only from its protected proposal on the same vacant stack", async () => {
  const account = "111122223333",
    region = "eu-west-1",
    name = "wardensec-defend";
  const vacant = { account, region, name, stack_id: null };
  const intent: DeploymentIntent = {
    v: 2,
    install_id: "abcdefgh",
    account,
    region,
    target: { kind: "stack", name },
    parameters: {},
    code: {},
    before_sha256: startingStateSha256(vacant),
    template_sha256: "1".repeat(64),
    release_sha256: "2".repeat(64),
    nonce: "3".repeat(64),
  };
  const set = `wd-applier-${"1".repeat(16)}-${"2".repeat(32)}`;
  const root = `arn:aws:cloudformation:${region}:${account}`;
  const stackId = `${root}:stack/${name}/1234`,
    changeSetId = `${root}:changeSet/${set}/00000000-1111-4222-8333-444455556667`;
  const proposal = {
    stackName: name,
    stackId,
    changeSetId,
    changeSetName: set,
    status: "CREATE_COMPLETE",
    executionStatus: "AVAILABLE",
  };
  const cloud = {
    describeStacks: vi.fn().mockResolvedValue({ next: null, items: [{ stackId, stackStatus: "REVIEW_IN_PROGRESS" }] }),
    describeChangeSet: vi.fn().mockResolvedValue(proposal),
  };
  const request = {
    StackName: name,
    ChangeSetName: set,
    ClientToken: set,
    ChangeSetType: "CREATE",
    RoleARN: `arn:aws:iam::${account}:role/Wardensec-Deploy`,
    Capabilities: ["CAPABILITY_NAMED_IAM"],
    Tags: [{ Key: "wardensec:install", Value: intent.install_id }],
    Parameters: [],
    Description: "Reviewed vacant deployment",
    IncludeNestedStacks: false,
    TemplateURL: "https://example.test/deployment-template.yaml",
  } as const;
  const origin = vi.fn().mockResolvedValue({
    next: null,
    items: [
      {
        stackId,
        operationId: "create",
        operationType: "CREATE_CHANGESET",
        clientRequestToken: set,
        time: new Date(0),
      },
    ],
  });
  const recover = () =>
    reconcileVacantChangeSet({ ...cloud, describeStackOperations: origin }, intent, request, async () => undefined);
  await expect(recover()).resolves.toEqual({ arn: changeSetId, stackId });
  const substitute = changeSetId.replace(/[0-9a-f]$/, (last) => (last === "a" ? "b" : "a"));
  const originalEvents = await origin();
  origin.mockImplementation(async (_stack, _cursor, arn) =>
    arn === substitute ? { next: null, items: [] } : originalEvents,
  );
  cloud.describeChangeSet.mockResolvedValue({ ...proposal, changeSetId: substitute });
  await expect(recover()).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
  expect(origin).toHaveBeenCalledWith(stackId, null, substitute);
  cloud.describeChangeSet.mockResolvedValue(proposal);
  origin.mockResolvedValue(originalEvents);
  const keep = Buffer.from(`${set}\n${JSON.stringify(request)}`);
  const sendOnRestart = vi.fn();
  const replaceReceipt = vi.fn();
  const resumed = vacantChangeSetWriter({ createChangeSet: sendOnRestart }, keep, replaceReceipt, recover);
  const approvedEvent = {
    stackId,
    operationId: "approved-create",
    operationType: "CREATE_CHANGESET",
    clientRequestToken: set,
    time: new Date(0),
  };
  const foreign = { ...approvedEvent, stackId: `${stackId}-foreign`, operationId: "foreign-create" };
  for (const events of [
    [foreign],
    [approvedEvent, foreign],
    [{ ...approvedEvent, clientRequestToken: "other-token" }],
  ]) {
    origin.mockResolvedValue({ next: null, items: events });
    await expect(resumed(request)).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
  }
  expect(sendOnRestart).not.toHaveBeenCalled();
  expect(replaceReceipt).not.toHaveBeenCalled();
  expect(keep).toEqual(Buffer.from(`${set}\n${JSON.stringify(request)}`));
  origin.mockResolvedValue(originalEvents);
  const approvedOperation = {
    next: null,
    items: [
      {
        stackId,
        operationId: "create",
        operationType: "CREATE_CHANGESET",
        clientRequestToken: set,
        time: new Date(0),
      },
    ],
  };
  for (const cutoff of ["before send", "after send", "after reply"] as const) {
    const interrupted = new Error("Process exited");
    let durable: Buffer | null = null;
    let accepted = 0;
    const send = vi.fn(() => {
      accepted++;
      if (cutoff === "after send") return Promise.reject(new TransportError("deadline", "lost reply"));
      return Promise.resolve({ arn: changeSetId, stackId });
    });
    const writeReceipt = (receipt: Buffer) => {
      durable = Buffer.from(receipt);
      return cutoff === "before send" ? Promise.reject(interrupted) : Promise.resolve();
    };
    const acknowledge = vi.fn((result: { arn: string; stackId: string }) => {
      expect(result).toEqual({ arn: changeSetId, stackId });
      return cutoff === "after reply" ? Promise.reject(interrupted) : Promise.resolve();
    });
    const initial = vacantChangeSetWriter({ createChangeSet: send }, null, writeReceipt, recover, acknowledge);
    if (cutoff === "after reply") {
      await expect(initial(request)).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN", cause: interrupted });
      expect(acknowledge).toHaveBeenCalledOnce();
    } else {
      await expect(initial(request)).rejects.toThrow();
      expect(acknowledge).not.toHaveBeenCalled();
    }
    if (durable === null) throw new Error("The request receipt was lost.");
    const restartedSend = vi.fn().mockRejectedValue(new Error("A restarted vacant proposal cannot send"));
    const restartedReads = {
      describeStacks: vi.fn().mockResolvedValue({
        next: null,
        items: accepted === 0 ? [] : [{ stackId, stackStatus: "REVIEW_IN_PROGRESS" }],
      }),
      describeChangeSet: vi.fn().mockResolvedValue(proposal),
      describeStackOperations: vi.fn().mockResolvedValue(approvedOperation),
    };
    const restart = vacantChangeSetWriter({ createChangeSet: restartedSend }, Buffer.from(durable), vi.fn(), (input) =>
      reconcileVacantChangeSet(restartedReads, intent, input, async () => undefined),
    );
    if (cutoff === "before send") {
      await expect(restart(request)).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
      expect(accepted).toBe(0);
    } else {
      await expect(restart(request)).resolves.toEqual({ arn: changeSetId, stackId });
      expect(accepted).toBe(1);
    }
    expect(restartedSend).not.toHaveBeenCalled();
    expect(durable).toEqual(Buffer.from(`${set}\n${JSON.stringify(request)}`));
  }
  for (const mismatch of [
    { stackId: `${stackId}x` },
    { changeSetName: "wrong" },
    { changeSetId: changeSetId.replace(account, "222233334444") },
    { executionStatus: "EXECUTE_COMPLETE" },
  ]) {
    cloud.describeChangeSet.mockResolvedValue({ ...proposal, ...mismatch });
    await expect(recover()).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
  }
  cloud.describeChangeSet.mockResolvedValue(proposal);

  const denied = new AwsError("cloudformation", "DescribeEvents", "denied", 403, "AccessDenied", null);
  origin.mockClear().mockRejectedValueOnce(denied);
  await expect(recover()).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN", cause: denied });
  expect(origin).toHaveBeenCalledExactlyOnceWith(stackId, null, changeSetId);

  origin.mockClear();
  cloud.describeStacks.mockResolvedValueOnce({ items: [], next: null });
  await expect(recover()).resolves.toEqual({ arn: changeSetId, stackId });
  expect(origin).toHaveBeenCalledExactlyOnceWith(stackId, null, changeSetId);

  origin.mockResolvedValue({
    next: null,
    items: [
      {
        stackId,
        operationId: "other",
        operationType: "CREATE_CHANGESET",
        clientRequestToken: "other-writer",
        time: new Date(0),
      },
    ],
  });
  await expect(recover()).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
});

it("does not invoke the applier's nonce generator when reusing an outstanding proposal", async () => {
  const body = Buffer.from("Resources: {}");
  const sha256 = createHash("sha256").update(body).digest("hex");
  const intent: DeploymentIntent = {
    v: 2,
    account: "111122223333",
    region: REGION,
    install_id: "abcdefgh",
    release_sha256: "1".repeat(64),
    template_sha256: sha256,
    target: { kind: "stack", name: "wardensec-defend" },
    before_sha256: "2".repeat(64),
    nonce: "3".repeat(64),
    parameters: {},
    code: {},
  };
  const stop = new Error("stop before any deployment");
  const createChangeSet = vi.fn<StackWriter["cfn"]["createChangeSet"]>().mockRejectedValue(stop);
  const newProposalNonce = vi.fn((size: number) => Buffer.alloc(size, 0x35));
  const writer: StackWriter = {
    artifactRegion: REGION,
    clock: { now: () => 0, sleep: async () => undefined },
    stillApproved: async () => true,
    execute: vi.fn(),
    newProposalNonce,
    cfn: {
      createChangeSet,
      describeStack: vi.fn().mockResolvedValue("absent"),
      describeChangeSet: vi.fn(),
      continueUpdateRollback: vi.fn(),
      executionOf: vi.fn(),
      deleteChangeSet: vi.fn(),
      getStackTemplate: vi.fn(),
      getTemplate: vi.fn(),
    },
  };
  const artifact = {
    file: { name: "wardensec-defend.yaml", sha256, bytes: body.length },
    canon: { sha256, name: "wardensec-defend.yaml" },
    bytes: body,
    version: "approved-version",
  } as StackArtifact;
  await expect(applyVerifiedStack(writer, intent, artifact, [])).rejects.toThrow(stop);
  expect(newProposalNonce).toHaveBeenCalledExactlyOnceWith(16);
  const prior = createChangeSet.mock.calls[0]?.[0];
  newProposalNonce.mockClear();
  await expect(
    applyVerifiedStack({ ...writer, proposalNonce: Buffer.alloc(16, 0x35) }, intent, artifact, []),
  ).rejects.toThrow(stop);
  expect(newProposalNonce).not.toHaveBeenCalled();
  expect(createChangeSet.mock.calls.at(-1)?.[0]).toEqual(prior);
});

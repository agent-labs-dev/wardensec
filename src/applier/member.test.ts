import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { AwsError } from "../awslite/http.js";
import type { PutResult } from "../awslite/s3.js";
import { type DeploymentIntent, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { canonicalJson, parseTemplateStrict } from "../release/canon.js";
import { deploymentClaim } from "./claim.js";
import { applyMemberInstances, memberOperationId, memberOperationSettled, readMemberState } from "./member.js";
import { outcomeBytes, readOutcome } from "./outcome.js";

const account = "111122223333";
const member = "444455556666";
const install = "abcd2345";
const region = "us-east-1";
const name = "wardensec-member-defend";
const id = `${name}:01234567-0000-0000-0000-000000000001`;
const template = "Resources: {}\n";
const canonSha = createHash("sha256")
  .update(canonicalJson(parseTemplateStrict(Buffer.from(template))))
  .digest("hex");
const intent: DeploymentIntent = {
  v: 2,
  account,
  region,
  install_id: install,
  target: { kind: "member-instances", name, stackset_id: id, accounts: [member] },
  parameters: { DefendEnabled: "yes", HubAccountId: account },
  code: {},
  release_sha256: "1".repeat(64),
  template_sha256: "2".repeat(64),
  before_sha256: "3".repeat(64),
  nonce: "5".repeat(64),
};

function fixture() {
  const held = {
    id,
    arn: `arn:aws:cloudformation:${region}:${account}:stackset/${id}`,
    name,
    status: "ACTIVE",
    template,
    administrationRole: `arn:aws:iam::${account}:role/Wardensec-MemberAdmin`,
    executionRole: "Wardensec-MemberExec",
    permissionModel: "SELF_MANAGED",
    parameters: [
      { key: "DefendEnabled", value: "no" },
      { key: "HubAccountId", value: account },
    ],
    tags: [{ key: "wardensec:member-executor", value: install }],
  };
  const cfn = {
    describeStackSet: vi.fn().mockResolvedValue(held),
    describeStackInstance: vi.fn().mockResolvedValue({ status: "CURRENT", overrides: { HubAccountId: account } }),
    updateStackInstances: vi.fn((request: { operationId: string }) =>
      Promise.resolve({ operationId: request.operationId }),
    ),
    describeStackSetOperation: vi.fn((stackSetId: string, operationId: string) =>
      Promise.resolve({ status: "RUNNING", stackSetId, operationId }),
    ),
  };
  return { cfn, held };
}

describe("the admitted member deployment", () => {
  it("keeps an attempt with missing operation history inconclusive and uses a new token under a fresh approval", async () => {
    const { cfn } = fixture();
    const original = "a".repeat(64);
    const renewed = "b".repeat(64);
    const before = await readMemberState(cfn, intent, canonSha);
    if (!before) throw new Error("admitted StackSet unavailable");
    const signed = { ...intent, before_sha256: before.before };
    const oldToken = memberOperationId(signed, undefined, original);
    const describeStackSetOperation = vi
      .fn()
      .mockRejectedValue(
        new AwsError("cloudformation", "DescribeStackSetOperation", "client", 404, "OperationNotFoundException", null),
      );
    const attempt = outcomeBytes(original, signed, 1, id, oldToken, canonSha);
    expect(await readOutcome({ ...cfn, describeStackSetOperation } as never, original, signed, attempt)).toBe(
      "pending",
    );
    const token = memberOperationId(signed, undefined, renewed);
    expect(token).not.toBe(oldToken);
    const objects = new Set<string>();
    const s3 = {
      putObjectIfAbsent: (_bucket: string, key: string): Promise<PutResult> => {
        if (objects.has(key)) return Promise.resolve({ ok: false, reason: "exists", date: null });
        objects.add(key);
        return Promise.resolve({ ok: true, versionId: "1", etag: "etag", date: null });
      },
    };
    const claim = (approval: string) =>
      deploymentClaim({
        s3,
        journalBucket: "journal",
        approvalFor: () => approval,
        startingStateSha256: () => Promise.resolve(signed.before_sha256),
      });
    const hash = deploymentIntentSha256(signed);
    const wait = () => Promise.resolve();
    await expect(claim(original)(signed, hash, wait)).resolves.toBe("applied");
    await expect(claim(original)(signed, hash, wait)).resolves.toBe("replay");
    await expect(
      claim(renewed)(signed, hash, async () => {
        await expect(
          applyMemberInstances(cfn, signed, canonSha, () => Promise.resolve(true), false, undefined, true, renewed),
        ).resolves.toEqual({ operation: token });
      }),
    ).resolves.toBe("applied");
    expect(cfn.updateStackInstances).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ operationId: token }));
  });

  it("submits every signed parameter to the existing instance and uses the immutable StackSet ID", async () => {
    const { cfn } = fixture();
    const before = await readMemberState(cfn, intent, canonSha);
    if (!before) throw new Error("admitted StackSet unavailable");
    await expect(
      applyMemberInstances(cfn, { ...intent, before_sha256: before.before }, canonSha, () => Promise.resolve(true)),
    ).resolves.toMatchObject({ operation: expect.stringMatching(/^wd-applier-/) });
    expect(cfn.describeStackInstance).toHaveBeenCalledWith(id, member, region);
    expect(cfn.updateStackInstances).toHaveBeenCalledExactlyOnceWith({
      stackSet: id,
      accounts: [member],
      regions: [region],
      overrides: [
        { key: "DefendEnabled", value: "yes" },
        { key: "HubAccountId", value: account },
      ],
      operationId: expect.stringMatching(/^wd-applier-[0-9a-f]{40}$/),
    });
  });

  it("uses the signed global target Region under the home StackSet and rejects an outside Region", async () => {
    const { cfn, held } = fixture();
    const home = "eu-central-1";
    held.arn = `arn:aws:cloudformation:${home}:${account}:stackset/${id}`;
    const global: DeploymentIntent = {
      ...intent,
      region: home,
      target: { kind: "member-instances", name, stackset_id: id, accounts: [member], instance_region: region },
    };
    const before = await readMemberState(cfn, global, canonSha);
    expect(before).not.toBeNull();
    if (!before || global.target.kind !== "member-instances") throw new Error("global instance unavailable");
    await expect(
      applyMemberInstances(cfn, { ...global, before_sha256: before.before }, canonSha, () => Promise.resolve(true)),
    ).resolves.toMatchObject({ operation: expect.any(String) });
    expect(cfn.updateStackInstances).toHaveBeenCalledWith(expect.objectContaining({ regions: [region] }));
    await expect(
      readMemberState(
        cfn,
        {
          ...global,
          target: { ...global.target, instance_region: "ap-southeast-2" },
        },
        canonSha,
      ),
    ).resolves.toBeNull();
  });

  it.each(["failed operation", "partial results", "drifted parameters"])(
    "does not allow an applied receipt after an accepted operation with %s",
    async (failure) => {
      const second = "222233334444";
      const approved: DeploymentIntent = {
        ...intent,
        target: { kind: "member-instances", name, stackset_id: id, accounts: [member, second].sort() },
      };
      const { cfn } = fixture();
      const before = await readMemberState(cfn, approved, canonSha);
      if (!before) throw new Error("admitted StackSet unavailable");
      const pending = vi.fn<(operation: string) => Promise<void>>().mockResolvedValue(undefined);
      const submitted = await applyMemberInstances(
        cfn,
        { ...approved, before_sha256: before.before },
        canonSha,
        () => Promise.resolve(true),
        false,
        pending,
      );
      if (typeof submitted === "string") throw new Error("StackSet operation was not accepted");
      expect(pending).toHaveBeenCalledExactlyOnceWith(submitted.operation, cfn.updateStackInstances.mock.calls[0]?.[0]);
      const readers = {
        ...cfn,
        describeStackSetOperation: vi.fn().mockImplementation(async (stackSetId, operationId) => ({
          status: failure === "failed operation" ? "FAILED" : "SUCCEEDED",
          stackSetId,
          operationId,
        })),
        listStackSetOperationResults: vi.fn().mockResolvedValue({
          next: null,
          items: [
            { account: member, region, status: "SUCCEEDED" },
            { account: second, region, status: failure === "partial results" ? "FAILED" : "SUCCEEDED" },
          ],
        }),
      };
      cfn.describeStackInstance.mockResolvedValue({
        status: "CURRENT",
        overrides: failure === "drifted parameters" ? { HubAccountId: account } : approved.parameters,
      });
      await expect(memberOperationSettled(readers, approved, canonSha, submitted.operation)).resolves.toBe(false);
      readers.describeStackSetOperation.mockImplementation(async (stackSetId, operationId) => ({
        status: "SUCCEEDED",
        stackSetId,
        operationId,
      }));
      readers.listStackSetOperationResults.mockResolvedValue({
        next: null,
        items: [member, second].map((account) => ({ account, region, status: "SUCCEEDED" })),
      });
      cfn.describeStackInstance.mockResolvedValue({ status: "CURRENT", overrides: approved.parameters });
      await expect(memberOperationSettled(readers, approved, canonSha, submitted.operation)).resolves.toBe(true);
    },
  );

  it("reads back an update whose reply was lost after acceptance, and sends it once", async () => {
    const { cfn } = fixture();
    const before = await readMemberState(cfn, intent, canonSha);
    if (!before) throw new Error("admitted StackSet unavailable");
    let sends = 0;
    const lost = {
      ...cfn,
      updateStackInstances: vi.fn(() => {
        sends++;
        return Promise.reject(
          new AwsError("cloudformation", "UpdateStackInstances", "server", 500, "InternalError", null),
        );
      }),
      describeStackSetOperation: vi.fn(async (stackSetId: string, operationId: string) => ({
        status: "RUNNING",
        stackSetId,
        operationId,
      })),
    };
    await expect(
      applyMemberInstances(lost, { ...intent, before_sha256: before.before }, canonSha, () => Promise.resolve(true)),
    ).resolves.toEqual({ operation: memberOperationId({ ...intent, before_sha256: before.before }) });
    expect(sends).toBe(1);
  });

  it("holds a lost update reply unknown when the operation cannot be found, and sends it once", async () => {
    const { cfn } = fixture();
    const before = await readMemberState(cfn, intent, canonSha);
    if (!before) throw new Error("admitted StackSet unavailable");
    let sends = 0;
    const lost = {
      ...cfn,
      updateStackInstances: vi.fn(() => {
        sends++;
        return Promise.reject(
          new AwsError("cloudformation", "UpdateStackInstances", "server", 500, "InternalError", null),
        );
      }),
      describeStackSetOperation: vi
        .fn()
        .mockRejectedValue(
          new AwsError(
            "cloudformation",
            "DescribeStackSetOperation",
            "client",
            404,
            "OperationNotFoundException",
            null,
          ),
        ),
    };
    await expect(
      applyMemberInstances(lost, { ...intent, before_sha256: before.before }, canonSha, () => Promise.resolve(true)),
    ).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
    expect(sends).toBe(1);
  });

  it("refuses a member write when approval changes during the final instance read", async () => {
    const { cfn } = fixture();
    const before = await readMemberState(cfn, intent, canonSha);
    if (!before) throw new Error("admitted StackSet unavailable");
    let approved = true;
    cfn.describeStackInstance.mockImplementationOnce(() => {
      approved = false;
      return Promise.resolve({ status: "CURRENT", overrides: { HubAccountId: account } });
    });
    await expect(
      applyMemberInstances(cfn, { ...intent, before_sha256: before.before }, canonSha, () => Promise.resolve(approved)),
    ).resolves.toBe("refused");
    expect(cfn.updateStackInstances).not.toHaveBeenCalled();
  });

  it("refuses any admission, role, template or member override drift before writing", async () => {
    const { cfn, held } = fixture();
    const before = await readMemberState(cfn, intent, canonSha);
    if (!before) throw new Error("admitted StackSet unavailable");
    const approved = { ...intent, before_sha256: before.before };
    const authorize = () => Promise.resolve(true);
    for (const patch of [
      { tags: [] },
      { executionRole: "Other" },
      { administrationRole: "other" },
      { template: "Resources: { Other: { Type: AWS::IAM::Role } }\n" },
    ]) {
      cfn.describeStackSet.mockResolvedValue({ ...held, ...patch });
      await expect(applyMemberInstances(cfn, approved, canonSha, authorize)).resolves.toBe("refused");
    }
    cfn.describeStackSet.mockResolvedValue(held);
    cfn.describeStackInstance.mockResolvedValue({ status: "CURRENT", overrides: { HubAccountId: member } });
    await expect(applyMemberInstances(cfn, approved, canonSha, authorize)).resolves.toBe("refused");
    expect(cfn.updateStackInstances).not.toHaveBeenCalled();
  });

  it("reconciles drift to the same signed instance parameters, and rejects a replacement StackSet", async () => {
    const { cfn, held } = fixture();
    const before = await readMemberState(cfn, intent, canonSha);
    if (!before) throw new Error("admitted StackSet unavailable");
    const signed = { ...intent, before_sha256: before.before };
    cfn.describeStackInstance.mockResolvedValue({ status: "CURRENT", overrides: { HubAccountId: member } });
    await expect(applyMemberInstances(cfn, signed, canonSha, () => Promise.resolve(true), true)).resolves.toMatchObject(
      {
        operation: expect.stringMatching(/^wd-applier-/),
      },
    );
    expect(cfn.updateStackInstances).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        stackSet: id,
        overrides: [
          { key: "DefendEnabled", value: "yes" },
          { key: "HubAccountId", value: account },
        ],
      }),
    );
    const replacement = id.replace(/001$/, "002");
    cfn.describeStackSet.mockResolvedValue({ ...held, id: replacement, arn: held.arn.replace(id, replacement) });
    await expect(applyMemberInstances(cfn, signed, canonSha, () => Promise.resolve(true), true)).resolves.toBe(
      "refused",
    );
    expect(cfn.updateStackInstances).toHaveBeenCalledTimes(1);
  });
});

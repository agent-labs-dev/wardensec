import { describe, expect, it } from "vitest";
import { ProtocolInputError } from "../../awslite/protocol.js";
import { Fake, jsonAnswer, serviceOptions, xmlAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { RecoveryStepFailed } from "../recovery-failed.js";
import { recoverCfn, recoverLogs, recoverS3 } from "./aws.js";

const NAMES = { account: "111122223333", installId: "abcd2345" };

describe("the recovery's own calls", () => {
  it("touch only this install's buckets, log group and stacks", async () => {
    const fake = new Fake(() => jsonAnswer({}));
    const s3 = recoverS3(serviceOptions(fake.transport), NAMES);
    const logs = recoverLogs(serviceOptions(fake.transport), NAMES);
    const cfn = recoverCfn(serviceOptions(fake.transport), NAMES);
    for (const p of [
      s3.deleteBucket("wardensec-release-111122223333-abcd2345"),
      s3.deleteBucket("wardensec-state-111122223333-zzzz2345"),
      s3.bucket("customer-data"),
      logs.deleteLogGroup("/wardensec/gate"),
      cfn.deleteStack("wardensec-hub", "arn:aws:iam::111122223333:role/Admin", "t1"),
      cfn.deleteStack("customer-stack", "arn:aws:iam::111122223333:role/Wardensec-Deploy", "t1"),
    ]) {
      await expect(p).rejects.toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toEqual([]);
  });

  it("treats a bucket already gone as gone on retry", async () => {
    const fake = new Fake(() => xmlAnswer("<Error><Code>NoSuchBucket</Code></Error>", 404));
    const s3 = recoverS3(serviceOptions(fake.transport), NAMES);
    expect(await s3.bucket("wardensec-state-111122223333-abcd2345")).toBeNull();
    await s3.deleteBucket("wardensec-authority-111122223333-abcd2345-g01");
    expect(fake.requests.at(-1)?.method).toBe("DELETE");
  });

  describe("the ledger group's deletion protection", () => {
    const LEDGER = "/wardensec/ledger/abcd2345";
    const OWNED = { "wardensec:install": "abcd2345", product: "wardensec" };
    const READS = ["ListTagsForResource", "DescribeLogStreams"];
    const LIFTED = [...READS, "DeleteLogGroup", "PutLogGroupDeletionProtection"];
    const refusal = (code: string, status = 400) =>
      jsonAnswer({ __type: code, message: "chosen by someone else" }, status);
    type Answer = ReturnType<typeof jsonAnswer> | Error | undefined;

    /** A log service holding the ledger group. `over` answers the nth call of one operation in place of the service. */
    const service = (over: Record<string, (n: number) => Answer> = {}, o: { protected?: boolean } = {}) => {
      const group = { protected: o.protected ?? true, exists: true, streams: 0, tags: OWNED as Record<string, string> };
      const calls: Record<string, number> = {};
      const fake: Fake = new Fake((req) => {
        const op = fake.operations().at(-1) ?? "";
        const n = (calls[op] ?? 0) + 1;
        calls[op] = n;
        const instead = over[op]?.(n);
        if (instead instanceof Error) throw instead;
        if (instead !== undefined) return instead;
        if (!group.exists) return refusal("ResourceNotFoundException");
        if (op === "ListTagsForResource") return jsonAnswer({ tags: group.tags });
        if (op === "DescribeLogStreams")
          return jsonAnswer({
            logStreams: Array.from({ length: group.streams }, (_, i) => ({ logStreamName: `s${i}` })),
          });
        if (op === "PutLogGroupDeletionProtection") {
          const body = JSON.parse(req.body.toString("utf8")) as { deletionProtectionEnabled: boolean };
          group.protected = body.deletionProtectionEnabled;
          return jsonAnswer({});
        }
        if (group.protected) return refusal("InvalidParameterException");
        group.exists = false;
        return jsonAnswer({});
      });
      const remove = (name = LEDGER) => recoverLogs(serviceOptions(fake.transport), NAMES).deleteLogGroup(name);
      return { fake, group, remove };
    };

    it("is lifted on this install's own empty group, which is read again and then deleted", async () => {
      const w = service();
      await w.remove();
      expect(w.fake.operations()).toEqual([...LIFTED, ...READS, "DeleteLogGroup"]);
      expect(w.fake.json(0)).toEqual({ resourceArn: `arn:aws:logs:eu-west-1:111122223333:log-group:${LEDGER}` });
      expect(w.fake.json(3)).toEqual({ logGroupIdentifier: LEDGER, deletionProtectionEnabled: false });
      expect(w.group.exists).toBe(false);
    });

    it("is lifted when the delete is refused as a validation error too", async () => {
      const w = service({ DeleteLogGroup: (n) => (n === 1 ? refusal("ValidationException") : undefined) });
      await w.remove();
      expect(w.fake.operations()).toEqual([...LIFTED, ...READS, "DeleteLogGroup"]);
      expect(w.group.exists).toBe(false);
    });

    it.each<[string, Record<string, string>]>([
      ["another install's tag", { "wardensec:install": "zzzz2345" }],
      ["no install tag", { product: "wardensec" }],
      ["no tag at all", {}],
    ])("is never lifted on a group with %s, which is not deleted either", async (_what, tags) => {
      for (const isProtected of [true, false]) {
        const w = service({}, { protected: isProtected });
        w.group.tags = tags;
        await expect(w.remove()).rejects.toMatchObject({ call: "ListTagsForResource", resource: LEDGER });
        expect(w.fake.operations()).toEqual(["ListTagsForResource"]);
        expect(w.group).toMatchObject({ exists: true, protected: isProtected });
      }
    });

    it("is never lifted on a group that holds a stream, which is not deleted either", async () => {
      for (const isProtected of [true, false]) {
        const w = service({}, { protected: isProtected });
        w.group.streams = 1;
        await expect(w.remove()).rejects.toMatchObject({ call: "DescribeLogStreams", why: expect.any(String) });
        expect(w.fake.operations()).toEqual(READS);
        expect(w.group).toMatchObject({ exists: true, protected: isProtected });
      }
    });

    it.each(READS)("is never lifted when %s is refused", async (op) => {
      const w = service({ [op]: () => refusal("AccessDeniedException") });
      await expect(w.remove()).rejects.toMatchObject({ code: "AccessDeniedException", operation: op });
      expect(w.fake.operations()).not.toContain("PutLogGroupDeletionProtection");
      expect(w.fake.operations()).not.toContain("DeleteLogGroup");
    });

    it("is never lifted on another name or after another refusal of the delete", async () => {
      const w = service();
      for (const name of ["/wardensec/ledger/zzzz2345", `${LEDGER}/x`, "/wardensec/gate"])
        await expect(w.remove(name)).rejects.toBeInstanceOf(ProtocolInputError);
      expect(w.fake.requests).toEqual([]);
      const denied = service({ DeleteLogGroup: () => refusal("AccessDeniedException") });
      await expect(denied.remove()).rejects.toMatchObject({ code: "AccessDeniedException" });
      expect(denied.fake.operations()).toEqual([...READS, "DeleteLogGroup"]);
    });

    it("is turned on again when a stream or another owner appeared after the lift", async () => {
      const raced = service({
        DescribeLogStreams: (n) => (n === 2 ? jsonAnswer({ logStreams: [{ logStreamName: "late" }] }) : undefined),
      });
      await expect(raced.remove()).rejects.toMatchObject({ call: "DescribeLogStreams" });
      expect(raced.fake.operations()).toEqual([...LIFTED, ...READS, "PutLogGroupDeletionProtection"]);
      expect(raced.fake.json()).toEqual({ logGroupIdentifier: LEDGER, deletionProtectionEnabled: true });
      expect(raced.group).toMatchObject({ exists: true, protected: true });
      const retagged = service({
        ListTagsForResource: (n) => (n === 2 ? jsonAnswer({ tags: { "wardensec:install": "zzzz2345" } }) : undefined),
      });
      await expect(retagged.remove()).rejects.toMatchObject({ call: "ListTagsForResource" });
      expect(retagged.group).toMatchObject({ exists: true, protected: true });
    });

    it.each<[string, string, number, Answer]>([
      ["the tags cannot be read", "ListTagsForResource", 2, refusal("AccessDeniedException")],
      ["the streams cannot be read", "DescribeLogStreams", 2, refusal("AccessDeniedException")],
      ["the delete is refused", "DeleteLogGroup", 2, refusal("OperationAbortedException")],
      ["the delete gets no answer", "DeleteLogGroup", 2, new Error("socket hang up")],
    ])("is turned on again when, after the lift, %s", async (_what, op, at, answer) => {
      const w = service({ [op]: (n) => (n === at ? answer : undefined) });
      await expect(w.remove()).rejects.not.toBeInstanceOf(RecoveryStepFailed);
      expect(w.fake.json()).toEqual({ logGroupIdentifier: LEDGER, deletionProtectionEnabled: true });
      expect(w.group).toMatchObject({ exists: true, protected: true });
    });

    it("is turned on again when the reply to the lift was lost, and left alone when the lift was refused", async () => {
      const lost = service({
        PutLogGroupDeletionProtection: (n) => (n === 1 ? new Error("socket hang up") : undefined),
      });
      await expect(lost.remove()).rejects.toThrow();
      expect(lost.fake.operations()).toEqual([...LIFTED, "PutLogGroupDeletionProtection"]);
      expect(lost.group.protected).toBe(true);
      const denied = service({ PutLogGroupDeletionProtection: () => refusal("AccessDeniedException") });
      await expect(denied.remove()).rejects.toMatchObject({
        code: "AccessDeniedException",
        operation: "PutLogGroupDeletionProtection",
      });
      expect(denied.fake.operations()).toEqual(LIFTED);
    });

    it("says so when it could not be turned on again, with what stopped the delete", async () => {
      const w = service({
        DescribeLogStreams: (n) => (n === 2 ? jsonAnswer({ logStreams: [{ logStreamName: "late" }] }) : undefined),
        PutLogGroupDeletionProtection: (n) => (n === 2 ? refusal("AccessDeniedException") : undefined),
      });
      const failure = await w.remove().then(
        () => null,
        (e: unknown) => e,
      );
      expect(failure).toBeInstanceOf(RecoveryStepFailed);
      const f = failure as RecoveryStepFailed;
      expect([f.call, f.resource]).toEqual(["PutLogGroupDeletionProtection", LEDGER]);
      expect(f.why).toContain("holds log streams");
      expect(f.why).toContain("could not be turned on again");
      expect(f.why).toContain("AccessDeniedException");
      expect(f.why).not.toContain("chosen by someone else");
      expect(w.group).toMatchObject({ exists: true, protected: false });
    });

    it("takes a group already gone as gone, at the first read and at every later step", async () => {
      const gone = () => refusal("ResourceNotFoundException");
      for (const [op, at] of [
        ["ListTagsForResource", 1],
        ["DescribeLogStreams", 1],
        ["DeleteLogGroup", 1],
        ["PutLogGroupDeletionProtection", 1],
        ["ListTagsForResource", 2],
        ["DescribeLogStreams", 2],
        ["DeleteLogGroup", 2],
      ] as const) {
        const w = service({ [op]: (n) => (n === at ? gone() : undefined) });
        await w.remove();
        expect(w.fake.operations().at(-1), `${op} ${at}`).toBe(op);
      }
      // The delete landed and its reply was lost: there is no group left to protect.
      const w = service({
        DeleteLogGroup: (n) => (n === 2 ? new Error("socket hang up") : undefined),
        PutLogGroupDeletionProtection: (n) => (n === 2 ? gone() : undefined),
      });
      await w.remove();
    });
  });

  it.each(["", "V2"] as const)("recovery deletion pins the installed role %s", async (suffix) => {
    const fake = new Fake(() =>
      xmlAnswer(
        '<DeleteStackResponse xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/"><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></DeleteStackResponse>',
      ),
    );
    const cfn = recoverCfn(serviceOptions(fake.transport), { ...NAMES, deployRoleSuffix: suffix });
    const legacy = "arn:aws:iam::111122223333:role/Wardensec-Deploy";
    for (const other of [legacy + (suffix ? "" : "V2"), legacy.replace(NAMES.account, "444455556666") + suffix]) {
      await expect(cfn.deleteStack("wardensec-hub", other, "tok-1")).rejects.toThrow(`Wardensec-Deploy${suffix}`);
    }
    expect(fake.requests).toEqual([]);
    await cfn.deleteStack("wardensec-hub", legacy + suffix, "tok-1");
    const form = fake.form();
    expect([form.get("Action"), form.get("StackName"), form.get("RoleARN"), form.get("ClientRequestToken")]).toEqual([
      "DeleteStack",
      "wardensec-hub",
      legacy + suffix,
      "tok-1",
    ]);
  });

  it("refuses a DeleteStack AWS denied as RecoveryStepFailed naming the call, the stack and the AWS error", async () => {
    const fake = new Fake(() =>
      xmlAnswer(
        "<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>chosen by someone else</Message></Error><RequestId>r</RequestId></ErrorResponse>",
        403,
      ),
    );
    const failure = await recoverCfn(serviceOptions(fake.transport), NAMES)
      .deleteStack("wardensec-edge", "arn:aws:iam::111122223333:role/Wardensec-Deploy", "tok-1")
      .then(
        () => null,
        (e: unknown) => e,
      );
    expect(failure).toBeInstanceOf(RecoveryStepFailed);
    const f = failure as RecoveryStepFailed;
    expect([f.call, f.resource]).toEqual(["DeleteStack", "wardensec-edge"]);
    expect(f.why).toContain("AccessDenied");
    expect(f.why).not.toContain("chosen by someone else");
  });

  it("reads the stack's own oldest CREATE_IN_PROGRESS event: its reason and the token of the operation that started it", async () => {
    const ev = (logical: string, status: string, extra = "") =>
      `<member><StackId>sid</StackId><LogicalResourceId>${logical}</LogicalResourceId><ResourceType>${logical === "wardensec-hub" ? "AWS::CloudFormation::Stack" : "AWS::S3::Bucket"}</ResourceType><ResourceStatus>${status}</ResourceStatus>${extra}</member>`;
    const body = [
      ev("wardensec-hub", "ROLLBACK_COMPLETE"),
      ev("StateBucket", "CREATE_IN_PROGRESS", "<ClientRequestToken>wardensec-ffffffffffffffff</ClientRequestToken>"),
      ev(
        "wardensec-hub",
        "CREATE_IN_PROGRESS",
        "<ResourceStatusReason>User Initiated</ResourceStatusReason><ClientRequestToken>wardensec-0123456789abcdef</ClientRequestToken>",
      ),
      ev("wardensec-hub", "REVIEW_IN_PROGRESS", "<ResourceStatusReason>User Initiated</ResourceStatusReason>"),
    ].join("");
    const fake = new Fake(() =>
      xmlAnswer(
        `<DescribeStackEventsResponse xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/"><DescribeStackEventsResult><StackEvents>${body}</StackEvents></DescribeStackEventsResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></DescribeStackEventsResponse>`,
      ),
    );
    const cfn = recoverCfn(serviceOptions(fake.transport), NAMES);
    expect(await cfn.creation("wardensec-hub")).toEqual({
      stackId: "sid",
      reason: "User Initiated",
      token: "wardensec-0123456789abcdef",
    });
  });
});

describe("the recovery's resource record", () => {
  it("reads each resource's latest event with the stack id it is filed under", async () => {
    const ev = (status: string, extra = "") =>
      `<member><StackId>sid</StackId><LogicalResourceId>EdgeLogBucket</LogicalResourceId><PhysicalResourceId>wardensec-edge-logs-x</PhysicalResourceId><ResourceType>AWS::S3::Bucket</ResourceType><ResourceStatus>${status}</ResourceStatus>${extra}</member>`;
    const body = [ev("DELETE_SKIPPED"), ev("CREATE_COMPLETE")].join("");
    const fake = new Fake(() =>
      xmlAnswer(
        `<DescribeStackEventsResponse xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/"><DescribeStackEventsResult><StackEvents>${body}</StackEvents></DescribeStackEventsResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></DescribeStackEventsResponse>`,
      ),
    );
    expect(await recoverCfn(serviceOptions(fake.transport), NAMES).resources("wardensec-edge")).toEqual([
      {
        logicalId: "EdgeLogBucket",
        type: "AWS::S3::Bucket",
        physicalId: "wardensec-edge-logs-x",
        status: "DELETE_SKIPPED",
        stackId: "sid",
        created: true,
      },
    ]);
  });
});

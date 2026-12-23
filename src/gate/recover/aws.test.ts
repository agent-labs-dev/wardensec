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

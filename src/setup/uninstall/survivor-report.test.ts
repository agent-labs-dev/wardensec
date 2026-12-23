import { describe, expect, it } from "vitest";
import { HUB, inventory } from "../../footprint/__fixtures__/uninstall.js";
import { restorationReadback, SURVIVOR_READS, survivorReport } from "../../footprint/survivor-report.js";
import { realSdkLoader, type StubAnswer, stubRequestHandler } from "../../install/__fixtures__/real-sdk.js";
import { runtimeAwsCaller } from "../../install/aws-call.js";
import type { RemovalScope } from "../../install/removal-target.js";
import { SdkError, sdkLoader } from "../__fixtures__/sdk.js";

const install = "q2r3s4t5";
const scope: RemovalScope = { ...HUB, partition: "aws", install };
const hub = `arn:aws:cloudformation:${HUB.region}:${HUB.account}:stack/wardensec-hub/00000000-0000-0000-0000-000000000001`;
const state = `wardensec-state-${HUB.account}-${install}`;
const authority = `wardensec-authority-${HUB.account}-${install}-g1`;
const now = Date.parse("2026-11-27T12:00:00Z");
const created = "2026-11-21T14:03:01.000Z";
const listed = "2026-11-27T09:15:00.000Z";
const original = inventory();
const inv = {
  ...original,
  install_id: install,
  rows: original.rows.map((r) => ({
    ...r,
    id: r.name === "StateBucket" ? state : r.name === "AuthorityBucket" ? authority : r.id,
  })),
};

function report(routes: Parameters<typeof sdkLoader>[0], stack: string | null = null) {
  const fake = sdkLoader(routes);
  const reader = runtimeAwsCaller({ region: HUB.region, loader: fake.loader, allow: SURVIVOR_READS });
  return survivorReport(reader, scope, inv, stack, now);
}

describe("independent retained storage readback", () => {
  it.each([
    ["NoSuchEntity", 404, "absent"],
    ["NoSuchEntity", 400, "unread"],
    ["AccessDenied", 403, "unread"],
    ["Throttling", 429, "unread"],
    ["TransportFailure", null, "unread"],
  ] as const)("reports retained role read %s (%s) as %s", async (code, status, expected) => {
    const awsRole = "AWSServiceRoleForECS";
    const row = inv.rows.find(({ name }) => name === "StateBucket");
    if (row === undefined) throw new Error("missing fixture row");
    const estate = { ...inv, rows: [{ ...row, part: "ecs" as const, state: "present" as const }] };
    const { handler, sent } = stubRequestHandler(
      (): StubAnswer =>
        status === null
          ? { throws: new Error("fixture transport failure") }
          : {
              status,
              headers: { "content-type": "text/xml" },
              body: `<ErrorResponse><Error><Type>Sender</Type><Code>${code}</Code><Message>fixture response</Message></Error></ErrorResponse>`,
            },
    );
    const aws = runtimeAwsCaller({
      region: HUB.region,
      credentials: { accessKeyId: "AKIAEXAMPLE", secretAccessKey: "fixture" },
      loader: realSdkLoader(handler).loader,
      allow: SURVIVOR_READS,
      sleep: async () => undefined,
    });
    expect(await survivorReport(aws, scope, estate, null, now)).toContain(
      `  ${awsRole}: ${expected} on direct IAM read.`,
    );
    expect(sent.length).toBeGreaterThan(0);
    expect(sent.every(({ body }) => new URLSearchParams(body).get("RoleName") === awsRole)).toBe(true);
  });

  it("reports restoration as unavailable without a receipt for the original hub", () => {
    const receipt = { hub, privateDns: "verified", parentDelegation: "unread", nodeTraffic: "verified" } as const;
    expect(restorationReadback(scope, hub)).toContain("unavailable");
    expect(restorationReadback(scope, hub, { ...receipt, hub: "other" })).toContain("unavailable");
    expect(restorationReadback(scope, hub)).toContain("no shared setting is reported as restored");
    expect(restorationReadback(scope, hub, receipt)).toBe(
      "Restored, as the original hub receipt proves: private DNS, node traffic. Not proved by that receipt: parent delegation. Not captured before install, so not reported as restored: every other shared setting in your account.",
    );
    expect(restorationReadback(scope, hub, receipt)).not.toMatch(/everything|all shared settings/i);
  });
  it("distinguishes the original bucket creation events from S3's mutable timestamp", async () => {
    const lines = await report(
      {
        "cloudformation:DescribeStackEvents": () => ({
          StackEvents: [
            ["StateBucket", state],
            ["AuthorityBucket", authority],
            ["StateBucket", "other"],
          ].map(([LogicalResourceId, PhysicalResourceId]) => ({
            StackId: hub,
            LogicalResourceId,
            PhysicalResourceId,
            ResourceType: "AWS::S3::Bucket",
            ResourceStatus: "CREATE_COMPLETE",
            Timestamp: PhysicalResourceId === "other" ? listed : created,
          })),
        }),
        "s3:ListBuckets": (i) => ({ Buckets: [{ Name: i.Prefix, CreationDate: new Date(listed) }] }),
        "s3:ListObjectVersions": (i) => {
          expect(i.ExpectedBucketOwner).toBe(scope.account);
          return { IsTruncated: false };
        },
      },
      hub,
    );
    expect(lines.filter((l) => l.includes(`CloudFormation recorded creation at ${created}`))).toHaveLength(2);
    expect(lines.join("\n")).toContain(
      `aws s3api list-object-versions --bucket ${state} --expected-bucket-owner ${scope.account}`,
    );
    expect(lines.join("\n")).toContain("Use s3api get-object");
    expect(lines.filter((l) => l.includes(`S3 listed timestamp ${listed} can change`))).toHaveLength(2);
    expect(lines.some((l) => l.includes(`creation at ${listed}`))).toBe(false);
  });

  it("derives deadlines from version retention and keeps unread holds visible", async () => {
    const deadline = new Date("2026-12-26T12:00:00Z");
    const version = {
      Key: "example",
      VersionId: "one",
      Size: 1024 ** 3,
      StorageClass: "STANDARD",
      LastModified: new Date(now - 1000),
    };
    const lines = (
      await report({
        "s3:ListObjectVersions": () => ({
          IsTruncated: false,
          Versions: [version, { ...version, VersionId: "held", Size: 0 }],
        }),
        "s3:GetObjectRetention": (i) => {
          expect(i.ExpectedBucketOwner).toBe(scope.account);
          if (i.VersionId === "held") throw new SdkError("AccessDenied", 403);
          return { Retention: { RetainUntilDate: deadline } };
        },
        "s3:GetObjectLegalHold": (i) => ({ LegalHold: { Status: i.VersionId === "held" ? "ON" : "OFF" } }),
      })
    ).join("\n");
    expect(lines).toContain(
      `Read at ${new Date(now).toISOString()}: 2 object versions, 0 delete markers, 1,073,741,824 version bytes.`,
    );
    expect(lines).toContain("2 listed versions written in the past day");
    expect(lines).toContain("reference rate: $0.02/month");
    expect(lines).toContain("1 version on legal hold");
    expect(lines).toContain(`Latest verified version retention ends ${deadline.toISOString()}`);
    expect(lines).toContain("Some version retention or legal holds could not be read");
  });

  it("dates the usage metrics and leaves the deadline unknown for a truncated listing", async () => {
    const lines = (
      await report({
        "s3:ListObjectVersions": () => ({ IsTruncated: true }),
        "cloudwatch:GetMetricData": () => ({
          MetricDataResults: [
            {
              Id: "objects",
              StatusCode: "Complete",
              Values: [555360, 30],
              Timestamps: [new Date(now - 86400000), new Date(now - 172800000)],
            },
          ],
        }),
      })
    ).join("\n");
    expect(lines).toContain("555,360 objects, versions, markers and multipart parts as of ");
    expect(lines).toContain("Net change in that daily count: 555,330");
    expect(lines).toContain("Final lock deadline and legal holds unread");
  });
});

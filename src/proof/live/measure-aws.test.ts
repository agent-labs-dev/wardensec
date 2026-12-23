import { describe, expect, it } from "vitest";
import { Fake, jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import type { CanaryCluster } from "../cluster/canary.js";
import type { EstateAccess } from "./estate.js";
import { awsMeasurePorts, orgAccountCount } from "./measure-aws.js";

// The live ports over a fake estate: each SDK client answers the named command and throws on any other, so a call the
// adapters should not make fails where it was made, and the log shows every call was a read.

const HUB = "111122223333";
const MEMBER = "444455556666";
const CLUSTER = `arn:aws:eks:eu-west-1:${MEMBER}:cluster/prod`;
type Handler = (input: Record<string, unknown>, account: string, region: string) => unknown;

function fakeEstate(handlers: Record<string, Handler>): { estate: EstateAccess; calls: string[] } {
  const calls: string[] = [];
  const estate: EstateAccess = {
    hub_account: HUB,
    home_region: "us-east-1",
    partition: "aws",
    sdk: ((service: string, account: string, region: string) =>
      Promise.resolve({
        send: (cmd: { constructor: { name: string }; input: Record<string, unknown> }) => {
          const key = `${service}.${cmd.constructor.name}`;
          calls.push(key);
          const h = handlers[key];
          if (h === undefined) return Promise.reject(new Error(`unexpected call ${key}`));
          try {
            return Promise.resolve(h(cmd.input, account, region));
          } catch (e) {
            return Promise.reject(e);
          }
        },
      })) as never,
    lite: () => Promise.resolve({ accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "secret", sessionToken: "t" }),
  };
  return { estate, calls };
}

const noKube = (): CanaryCluster => {
  throw new Error("no cluster here");
};
const ports = (e: EstateAccess, over: Partial<Parameters<typeof awsMeasurePorts>[2]> = {}) =>
  awsMeasurePorts(e, "o-abc123def4", {
    lastGreen: () => Promise.resolve(null),
    defendOn: () => Promise.resolve(true),
    kube: noKube,
    ...over,
  });

describe("the trail the Lake line is sized from", () => {
  const trail = (name: string, o: Record<string, unknown> = {}) => ({
    Name: name,
    TrailARN: `arn:aws:cloudtrail:us-east-1:${MEMBER}:trail/${name}`,
    S3BucketName: `${name}-bucket`,
    IsMultiRegionTrail: false,
    IsOrganizationTrail: false,
    LogFileValidationEnabled: false,
    ...o,
  });

  it("prefers a live organization trail, carries the organization id and its validation flag, and only reads", async () => {
    const { estate, calls } = fakeEstate({
      "cloudtrail.DescribeTrailsCommand": () => ({
        trailList: [
          trail("local", { LogFileValidationEnabled: true }),
          trail("org", {
            IsOrganizationTrail: true,
            IsMultiRegionTrail: true,
            S3KeyPrefix: "ct",
            LogFileValidationEnabled: true,
          }),
          trail("off", { IsOrganizationTrail: true, IsMultiRegionTrail: true }),
        ],
      }),
      "cloudtrail.GetTrailStatusCommand": (i) => ({ IsLogging: !String(i.Name).endsWith("/off") }),
    });
    expect(await ports(estate).trails.trail(MEMBER)).toEqual({
      name: "org",
      bucket: "org-bucket",
      prefix: "ct",
      org_id: "o-abc123def4",
      validation: true,
    });
    expect(calls.every((c) => /\.(Describe|Get|List)/.test(c))).toBe(true);
  });

  it("is null when no trail delivers to S3 or every one is off, and an unreadable status drops a local trail", async () => {
    const none = fakeEstate({
      "cloudtrail.DescribeTrailsCommand": () => ({ trailList: [{ Name: "x", TrailARN: "arn" }] }),
    });
    expect(await ports(none.estate).trails.trail(MEMBER)).toBeNull();
    const off = fakeEstate({
      "cloudtrail.DescribeTrailsCommand": () => ({ trailList: [trail("a")] }),
      "cloudtrail.GetTrailStatusCommand": () => ({ IsLogging: false }),
    });
    expect(await ports(off.estate).trails.trail(MEMBER)).toBeNull();
    const denied = fakeEstate({
      "cloudtrail.DescribeTrailsCommand": () => ({ trailList: [trail("a")] }),
      "cloudtrail.GetTrailStatusCommand": () => {
        throw new Error("denied");
      },
    });
    expect(await ports(denied.estate).trails.trail(MEMBER)).toBeNull();
  });
});

describe("the trail bucket's listings", () => {
  it("lists common prefixes and object metadata page by page, following one bucket-Region answer", async () => {
    const regions: string[] = [];
    const { estate } = fakeEstate({
      "s3.ListObjectsV2Command": (i, account, region) => {
        regions.push(`${account}@${region}`);
        if (region === "us-east-1") {
          const e = new Error("wrong region") as Error & { $response: { headers: Record<string, string> } };
          e.$response = { headers: { "x-amz-bucket-region": "eu-west-1" } };
          throw e;
        }
        if (i.Delimiter === "/")
          return { CommonPrefixes: [{ Prefix: "AWSLogs/x/CloudTrail/eu-west-1/" }], IsTruncated: false };
        return i.ContinuationToken === undefined
          ? {
              Contents: [{ Key: "a", Size: 10, LastModified: new Date("2026-11-02T01:00:00Z") }],
              IsTruncated: true,
              NextContinuationToken: "t",
            }
          : { Contents: [{ Key: "b", Size: 20, LastModified: new Date("2026-11-02T02:00:00Z") }], IsTruncated: false };
      },
    });
    const t = ports(estate).trails;
    expect(await t.prefixes("bucket", "AWSLogs/x/CloudTrail/")).toEqual(["AWSLogs/x/CloudTrail/eu-west-1/"]);
    expect(await t.objects("bucket", "AWSLogs/x/CloudTrail/eu-west-1/2026/11/02/")).toEqual([
      { key: "a", size: 10, last_modified: "2026-11-02T01:00:00.000Z" },
      { key: "b", size: 20, last_modified: "2026-11-02T02:00:00.000Z" },
    ]);
    // always the hub's session, and the bucket's Region is remembered after the first answer.
    expect(regions).toEqual([`${HUB}@us-east-1`, `${HUB}@eu-west-1`, `${HUB}@eu-west-1`, `${HUB}@eu-west-1`]);
  });

  it("refuses a truncated listing that names no next page", async () => {
    const { estate } = fakeEstate({ "s3.ListObjectsV2Command": () => ({ IsTruncated: true }) });
    await expect(ports(estate).trails.objects("bucket", "p/")).rejects.toThrow(/no next token/);
  });
});

describe("the other reads", () => {
  it("answers Access Analyzer by asking, the policy simulator one question at a time, and the organization by counting", async () => {
    const { estate } = fakeEstate({
      "accessanalyzer.ListAnalyzersCommand": () => ({ analyzers: [] }),
      "iam.SimulateCustomPolicyCommand": (i) => ({
        EvaluationResults: [
          {
            EvalDecision:
              i.ActionNames instanceof Array && i.ActionNames[0] === "s3:GetObject" ? "allowed" : "explicitDeny",
          },
        ],
      }),
      "organizations.ListAccountsCommand": (i) =>
        i.NextToken === undefined
          ? { Accounts: [{ Status: "ACTIVE" }, { Status: "SUSPENDED" }], NextToken: "n" }
          : { Accounts: [{ Status: "ACTIVE" }, { Status: "ACTIVE" }] },
    });
    const p = ports(estate);
    expect(await p.analyzer.available(MEMBER, "eu-west-1")).toBe(true);
    const q = (action: string) =>
      p.simulator({
        PolicyInputList: ["{}"],
        PermissionsBoundaryPolicyInputList: ["{}"],
        ActionNames: [action],
        ResourceArns: ["*"],
        ContextEntries: [
          { ContextKeyName: "aws:RequestedRegion", ContextKeyType: "string", ContextKeyValues: ["eu-west-1"] },
        ],
      });
    expect(await q("s3:GetObject")).toBe("allowed");
    expect(await q("s3:PutObject")).toBe("explicitDeny");
    expect(await p.org.accountCount()).toBe(3);
    expect(await orgAccountCount(estate)).toBe(3);
  });

  it("refuses a simulator answer that is not exactly one decision", async () => {
    const { estate } = fakeEstate({ "iam.SimulateCustomPolicyCommand": () => ({ EvaluationResults: [] }) });
    await expect(
      ports(estate).simulator({
        PolicyInputList: [],
        PermissionsBoundaryPolicyInputList: [],
        ActionNames: ["s3:GetObject"],
        ResourceArns: ["*"],
        ContextEntries: [],
      }),
    ).rejects.toThrow(/no single decision/);
  });

  it("reads Bedrock access as authorized, agreed, entitled and offered in the Region, and no less", async () => {
    const answer = (over: Record<string, unknown> = {}) => ({
      modelId: "anthropic.claude-sonnet-4-6",
      authorizationStatus: "AUTHORIZED",
      agreementAvailability: { status: "AVAILABLE" },
      entitlementAvailability: "AVAILABLE",
      regionAvailability: "AVAILABLE",
      ...over,
    });
    const { estate } = fakeEstate({});
    for (const [over, want] of [
      [{}, true],
      [{ authorizationStatus: "NOT_AUTHORIZED" }, false],
      [{ regionAvailability: "NOT_AVAILABLE" }, false],
      [{ agreementAvailability: { status: "PENDING" } }, false],
    ] as const) {
      const fake = new Fake(() => jsonAnswer(answer(over), 200, "application/json"));
      const p = ports(estate, { transport: fake.transport });
      expect(await p.bedrock.modelAccess("us-east-1", "anthropic.claude-sonnet-4-6")).toBe(want);
    }
  });
});

describe("the cluster's Fargate facts", () => {
  it("finds the cluster's subnets with no route to an internet gateway, the main table standing for an unassociated one", async () => {
    const { estate, calls } = fakeEstate({
      "eks.DescribeClusterCommand": () => ({
        cluster: { resourcesVpcConfig: { vpcId: "vpc-1", subnetIds: ["subnet-a", "subnet-b", "subnet-c"] } },
      }),
      "ec2.DescribeRouteTablesCommand": () => ({
        RouteTables: [
          { Associations: [{ SubnetId: "subnet-a" }], Routes: [{ GatewayId: "igw-1" }] },
          { Associations: [{ SubnetId: "subnet-b" }], Routes: [{ GatewayId: "local" }] },
          { Associations: [{ Main: true }], Routes: [{ GatewayId: "igw-1" }] },
        ],
      }),
      "eks.ListFargateProfilesCommand": () => ({ fargateProfileNames: [] }),
    });
    expect(await ports(estate).clusters.facts(CLUSTER)).toEqual({
      privateSubnets: ["subnet-b"],
      fargateInRegion: true,
    });
    expect(calls.every((c) => /\.(Describe|List)/.test(c))).toBe(true);
  });

  it("reads a Region that cannot list Fargate profiles as one without Fargate", async () => {
    const { estate } = fakeEstate({
      "eks.DescribeClusterCommand": () => ({
        cluster: { resourcesVpcConfig: { vpcId: "vpc-1", subnetIds: ["subnet-b"] } },
      }),
      "ec2.DescribeRouteTablesCommand": () => ({
        RouteTables: [{ Associations: [{ SubnetId: "subnet-b" }], Routes: [] }],
      }),
      "eks.ListFargateProfilesCommand": () => {
        throw new Error("not supported");
      },
    });
    expect(await ports(estate).clusters.facts(CLUSTER)).toEqual({
      privateSubnets: ["subnet-b"],
      fargateInRegion: false,
    });
  });
});

describe("the ledger and Defend", () => {
  it("hands the caller's readings through unchanged", async () => {
    const { estate } = fakeEstate({});
    const p = ports(estate, {
      lastGreen: (profile) => Promise.resolve(profile === "full" ? "2026-11-02T01:00:00Z" : null),
      defendOn: () => Promise.resolve(false),
    });
    expect(await p.runs.lastGreen("full")).toBe("2026-11-02T01:00:00Z");
    expect(await p.runs.lastGreen("log")).toBeNull();
    expect(await p.defend.on()).toBe(false);
    expect(p.now()).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });
});

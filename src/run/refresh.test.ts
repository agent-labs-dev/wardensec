import { describe, expect, it } from "vitest";
import { FakeClock } from "../collectors/aws/__fixtures__/clock.js";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import {
  type DescribeOutcome,
  executeRefresh,
  planRefresh,
  REFRESH_MAX_PER_SCOPE,
  REFRESH_SKIPS,
  REFRESH_TABLE,
  type RefreshEvent,
} from "./refresh.js";

const A = "111111111111";
const B = "222222222222";
const scope = { accounts: new Set([A, B]), regions: new Set(["us-east-1", "eu-west-1"]) };
let n = 0;

function ev(
  source: string,
  name: string,
  params: Record<string, unknown>,
  over: Partial<TrailEvent> = {},
): RefreshEvent {
  n += 1;
  return {
    account: over.recipientAccountId ?? A,
    event: {
      eventID: `e-${n}`,
      eventTime: "2026-10-20T10:01:00Z",
      eventSource: `${source}.amazonaws.com`,
      eventName: name,
      awsRegion: "us-east-1",
      recipientAccountId: A,
      requestParameters: params,
      ...over,
    } as TrailEvent,
  };
}

describe("planRefresh: a write names its resource, and the tick describes that resource alone", () => {
  it("turns the writes the table names into targeted describes, sorted and deduplicated", () => {
    const plan = planRefresh(
      [
        ev("iam", "AttachRolePolicy", { roleName: "deploy", policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" }),
        ev("ec2", "AuthorizeSecurityGroupIngress", { groupId: "sg-0123456789abcdef0" }),
        ev("iam", "PutRolePolicy", { roleName: "deploy" }),
        ev("s3", "PutBucketPolicy", { bucketName: "logs-bucket" }, { awsRegion: "eu-west-1" }),
        ev("iam", "CreateAccessKey", { userName: "ci" }, { awsRegion: "eu-west-1" }),
      ],
      scope,
    );
    expect(plan.targets).toEqual([
      { account: A, region: "eu-west-1", collector: "s3", api: "s3:GetBucketPolicy", id: "logs-bucket" },
      { account: A, region: "global", collector: "iam", api: "iam:GetRole", id: "deploy" },
      { account: A, region: "global", collector: "iam", api: "iam:GetUser", id: "ci" },
      {
        account: A,
        region: "us-east-1",
        collector: "ec2",
        api: "ec2:DescribeSecurityGroups",
        id: "sg-0123456789abcdef0",
      },
    ]);
    expect(plan.skipped.duplicate).toBe(1);
    expect(plan.complete).toBe(true);
  });

  it.each([
    ["eks", "UpdateClusterConfig", { name: "prod" }, "eks:DescribeCluster", "prod"],
    ...["CreateAccessEntry", "AssociateAccessPolicy", "DeleteAccessEntry"].map(
      (name) => ["eks", name, { clusterName: "prod", name: "other" }, "eks:DescribeCluster", "prod"] as const,
    ),
    ["cloudtrail", "PutEventSelectors", { trailName: "audit", name: "other" }, "cloudtrail:GetTrailStatus", "audit"],
    ["cloudtrail", "StopLogging", { name: "audit" }, "cloudtrail:GetTrailStatus", "audit"],
    [
      "ec2",
      "ModifySecurityGroupRules",
      { ModifySecurityGroupRulesRequest: { GroupId: "sg-12345678" } },
      "ec2:DescribeSecurityGroups",
      "sg-12345678",
    ],
    ["ec2", "ModifySecurityGroupRules", { groupId: "sg-12345678" }, "ec2:DescribeSecurityGroups", "sg-12345678"],
  ] as const)("reads the identifier CloudTrail records for %s %s", (service, name, params, api, id) => {
    const plan = planRefresh([ev(service, name, params)], scope);
    expect(plan.targets).toMatchObject([{ account: A, region: "us-east-1", api, id }]);
    expect(plan.skipped.unnamed).toBe(0);
  });

  it("validates a nested security group ID and ignores unrelated nested keys", () => {
    const plan = planRefresh(
      [
        ev("ec2", "ModifySecurityGroupRules", { ModifySecurityGroupRulesRequest: { GroupId: "not-a-group" } }),
        ev("ec2", "ModifySecurityGroupRules", { ModifySecurityGroupRulesRequest: null }),
        ev("ec2", "AuthorizeSecurityGroupIngress", { ModifySecurityGroupRulesRequest: { GroupId: "sg-12345678" } }),
      ],
      scope,
    );
    expect(plan.skipped.unnamed).toBe(3);
    expect(plan.targets).toEqual([]);
  });

  it("skips reads, failed calls and writes the table does not name, each under its closed reason", () => {
    const plan = planRefresh(
      [
        ev("iam", "GetRole", { roleName: "x" }),
        ev("iam", "AttachRolePolicy", { roleName: "x" }, { readOnly: true }),
        ev("iam", "AttachRolePolicy", { roleName: "x" }, { errorCode: "AccessDenied" }),
        ev("sqs", "SetQueueAttributes", { queueUrl: "q" }),
      ],
      scope,
    );
    expect(plan.targets).toEqual([]);
    expect(plan.skipped).toMatchObject({ not_targeted: 2, read_only: 1, failed_call: 1 });
  });

  it("refuses an account or region outside the scope, and an envelope that disagrees with the record", () => {
    const plan = planRefresh(
      [
        ev("ec2", "AuthorizeSecurityGroupIngress", { groupId: "sg-0123456789abcdef0" }, { awsRegion: "ap-south-1" }),
        ev(
          "ec2",
          "AuthorizeSecurityGroupIngress",
          { groupId: "sg-0123456789abcdef0" },
          { recipientAccountId: "333333333333" },
        ),
        { ...ev("iam", "CreateRole", { roleName: "x" }), account: B },
        ev("ec2", "AuthorizeSecurityGroupIngress", { groupId: "sg-0123456789abcdef0" }, { awsRegion: "../etc" }),
      ],
      scope,
    );
    expect(plan.targets).toEqual([]);
    expect(plan.skipped.out_of_scope).toBe(4);
  });

  it("takes an identifier only when it matches the closed shape of what it claims to be", () => {
    const hostile = ["deploy\nfake log line", "x".repeat(65), '{"a":1}', "role name", ""];
    const plan = planRefresh(
      [
        ...hostile.map((roleName) => ev("iam", "CreateRole", { roleName })),
        ev("iam", "CreateRole", { roleName: 42 }),
        ev("iam", "CreateRole", {}),
        ev("ec2", "AuthorizeSecurityGroupIngress", { groupId: "sg-NOTHEX" }),
        ev("s3", "PutBucketPolicy", { bucketName: "Upper_Case" }),
        ev("kms", "PutKeyPolicy", { keyId: "alias/x" }),
      ],
      scope,
    );
    expect(plan.targets).toEqual([]);
    expect(plan.skipped.unnamed).toBe(hostile.length + 5);
  });

  it("caps describes per scope; the rest wait for the sweep and the plan says it is not complete", () => {
    const many = Array.from({ length: REFRESH_MAX_PER_SCOPE + 5 }, (_, i) =>
      ev("iam", "CreateRole", { roleName: `role-${i}` }),
    );
    const plan = planRefresh(many, scope);
    expect(plan.targets).toHaveLength(REFRESH_MAX_PER_SCOPE);
    expect(plan.skipped.over_budget).toBe(5);
    expect(plan.complete).toBe(false);
    const total = planRefresh(many, scope, { per_scope: 100, per_tick: 7 });
    expect(total.targets).toHaveLength(7);
  });

  it("counts every event under exactly one target or skip", () => {
    const events = [
      ev("iam", "CreateRole", { roleName: "a" }),
      ev("iam", "CreateRole", { roleName: "a" }),
      ev("iam", "GetRole", { roleName: "a" }),
      ev("iam", "CreateRole", { roleName: "a b" }),
    ];
    const plan = planRefresh(events, scope);
    const skips = REFRESH_SKIPS.reduce((s, k) => s + plan.skipped[k], 0);
    expect(plan.targets.length + skips).toBe(events.length);
  });

  it("names only reads", () => {
    for (const rule of REFRESH_TABLE.values()) {
      if (rule.api === "lambda:ListFunctionUrlConfigs") continue;
      expect(rule.api).toMatch(/:(Get|Describe)[A-Za-z]+$/);
    }
  });
});

describe("executeRefresh", () => {
  const plan = planRefresh(
    ["a", "b", "c", "d"].map((roleName) => ev("iam", "CreateRole", { roleName })),
    scope,
  );

  it("describes each target and counts the answers", async () => {
    const answers: DescribeOutcome[] = ["found", "gone", "throttled", "found"];
    let i = 0;
    const run = await executeRefresh(plan, async () => answers[i++] ?? "failed", {
      clock: new FakeClock(),
      deadline_ms: Number.MAX_SAFE_INTEGER,
      signal: new AbortController().signal,
    });
    expect(run.outcomes).toEqual({
      found: 2,
      gone: 1,
      denied: 0,
      throttled: 1,
      failed: 0,
      unrouted: 0,
      not_reached: 0,
    });
    expect(run.complete).toBe(false);
  });

  it("counts a read the install does not route as answered, so the refresh is still complete", async () => {
    const answers: DescribeOutcome[] = ["found", "unrouted", "gone", "found"];
    let i = 0;
    const run = await executeRefresh(plan, async () => answers[i++] ?? "failed", {
      clock: new FakeClock(),
      deadline_ms: Number.MAX_SAFE_INTEGER,
      signal: new AbortController().signal,
    });
    expect(run.outcomes).toMatchObject({ unrouted: 1, failed: 0 });
    expect(run.complete).toBe(true);
  });

  it("a describer that throws or answers off the list is failed; one past the deadline is not reached", async () => {
    const clock = new FakeClock();
    let calls = 0;
    const run = await executeRefresh(
      plan,
      () => {
        calls += 1;
        clock.advance(10_000);
        if (calls === 1) return Promise.reject(new Error("socket"));
        return Promise.resolve("maybe" as DescribeOutcome);
      },
      { clock, deadline_ms: clock.now() + 15_000, signal: new AbortController().signal },
    );
    expect(run.outcomes).toMatchObject({ failed: 2, not_reached: 2 });
  });

  it("is complete when every target answered found or gone", async () => {
    const run = await executeRefresh(plan, async () => "gone", {
      clock: new FakeClock(),
      deadline_ms: Number.MAX_SAFE_INTEGER,
      signal: new AbortController().signal,
    });
    expect(run.complete).toBe(true);
  });
});

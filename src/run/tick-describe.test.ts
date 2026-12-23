import { describe, expect, it } from "vitest";
import { AwsError } from "../awslite/http.js";
import { Fake, jsonAnswer, REQUEST_ID, xmlAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { planRefresh, REFRESH_TABLE, type RefreshTarget } from "./refresh.js";
import { awsliteDescriber, outcomeOfError, type SdkDescribes } from "./tick-describe.js";

// The tick's describer: a write's named resource read with that account's own session, and every answer reduced to a
// closed outcome. IAM goes through the real awslite client over a recording transport; the three reads awslite does not
// carry yet go through the run's SDK clients, stood in for here.

const A = "111122223333";
const CREDS = { accessKeyId: "AKIAEXAMPLE", secretAccessKey: "secret", sessionToken: "token" };
const signal = new AbortController().signal;
const target = (over: Partial<RefreshTarget> = {}): RefreshTarget => ({
  account: A,
  region: "global",
  collector: "iam",
  api: "iam:GetRole",
  id: "deploy",
  ...over,
});
const ROLE = `<Role><Path>/</Path><RoleName>deploy</RoleName><RoleId>AROA3XFRBF535PLBIFPI4</RoleId><Arn>arn:aws:iam::${A}:role/deploy</Arn><CreateDate>2026-09-01T10:00:00Z</CreateDate><AssumeRolePolicyDocument>%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%5D%7D</AssumeRolePolicyDocument></Role>`;
const iamXml = `<GetRoleResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetRoleResult>${ROLE}</GetRoleResult><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></GetRoleResponse>`;
const errorXml = (code: string) =>
  `<ErrorResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><Error><Type>Sender</Type><Code>${code}</Code><Message>x</Message></Error><RequestId>${REQUEST_ID}</RequestId></ErrorResponse>`;

function sdkSpy() {
  const calls: string[] = [];
  let failWith: (Error & { name: string }) | null = null;
  const sdk: SdkDescribes = {
    bucketPolicy: (a, r, id) => {
      calls.push(`s3 ${a} ${r} ${id}`);
      return failWith === null ? Promise.resolve() : Promise.reject(failWith);
    },
    secret: (a, r, id) => {
      calls.push(`secret ${a} ${r} ${id}`);
      return Promise.resolve();
    },
    dbInstance: (a, r, id) => {
      calls.push(`rds ${a} ${r} ${id}`);
      return Promise.resolve();
    },
  };
  return {
    sdk,
    calls,
    fail: (name: string) => {
      failWith = Object.assign(new Error(name), { name });
    },
  };
}

describe("the tick's describer", () => {
  it.each([
    ["AddPermission20150331v2", "GetPolicy", "2015-03-31/functions/worker/policy", { Policy: "{}" }],
    [
      "UpdateFunctionConfiguration20150331v2",
      "GetRuntimeManagementConfig",
      "2021-07-20/functions/worker/runtime-management-config",
      { UpdateRuntimeOn: "Auto" },
    ],
    [
      "CreateFunctionUrlConfig20211031",
      "ListFunctionUrlConfigs",
      "2021-10-31/functions/worker/urls",
      { FunctionUrlConfigs: [{ AuthType: "AWS_IAM" }] },
    ],
    [
      "UpdateFunctionUrlConfig20211031",
      "ListFunctionUrlConfigs",
      "2021-10-31/functions/worker/urls",
      { FunctionUrlConfigs: [] },
    ],
  ] as const)("refreshes %s with one permitted read in the event region", async (eventName, operation, path, reply) => {
    const region = "us-east-1";
    const plan = planRefresh(
      [
        {
          account: A,
          event: {
            eventID: "write",
            eventTime: "2026-10-20T10:01:00Z",
            eventSource: "lambda.amazonaws.com",
            eventName,
            awsRegion: region,
            recipientAccountId: A,
            requestParameters: { functionName: "worker" },
          },
        },
      ],
      { accounts: new Set([A]), regions: new Set([region]) },
    );
    expect(plan.targets).toEqual([
      { account: A, region, id: "worker", collector: "lambda", api: `lambda:${operation}` },
    ]);
    const fake = new Fake(() => jsonAnswer(reply, 200, "application/json"));
    const describe = awsliteDescriber({
      credentialsFor: (account) => Promise.resolve(account === A ? CREDS : null),
      home_region: "eu-west-1",
      sdk: sdkSpy().sdk,
      options: { transport: fake.transport },
    });
    for (const t of plan.targets) {
      expect(await describe(t, signal)).toBe("found");
      expect(await describe({ ...t, id: "worker:live" }, signal)).toBe("failed");
    }
    expect(fake.operations()).toEqual([`GET /${path}`]);
    expect(fake.requests[0]?.headers.host).toBe("lambda.us-east-1.amazonaws.com");
  });

  it("never requests full function configuration during refresh", () => {
    expect([...REFRESH_TABLE.values()].map((rule) => rule.api)).not.toContain("lambda:GetFunctionConfiguration");
  });

  it("reads the named role with the account's own credentials and answers found", async () => {
    const fake = new Fake(() => xmlAnswer(iamXml));
    const { sdk } = sdkSpy();
    const d = awsliteDescriber({
      credentialsFor: () => Promise.resolve(CREDS),
      home_region: "eu-west-1",
      sdk,
      options: { transport: fake.transport, now: () => new Date("2026-10-05T12:00:00Z") },
    });
    expect(await d(target(), signal)).toBe("found");
    expect(fake.operations()).toEqual(["GetRole"]);
    expect(fake.form().get("RoleName")).toBe("deploy");
    expect(fake.requests[0]?.headers.authorization).toContain("AKIAEXAMPLE");
  });

  it("maps a missing resource to gone, a refusal to denied, a throttle to throttled, anything else to failed", async () => {
    const cases: [number, string, string][] = [
      [404, "NoSuchEntity", "gone"],
      [403, "AccessDenied", "denied"],
      [400, "Throttling", "throttled"],
      [500, "ServiceFailure", "failed"],
    ];
    for (const [status, code, want] of cases) {
      const fake = new Fake(() => xmlAnswer(errorXml(code), status));
      const d = awsliteDescriber({
        credentialsFor: () => Promise.resolve(CREDS),
        home_region: "eu-west-1",
        sdk: sdkSpy().sdk,
        options: { transport: fake.transport },
      });
      expect(await d(target(), signal), code).toBe(want);
    }
  });

  it("answers failed, without a call, for an account that has no session or a canceled tick", async () => {
    const fake = new Fake(() => xmlAnswer(iamXml));
    const none = awsliteDescriber({
      credentialsFor: () => Promise.resolve(null),
      home_region: "eu-west-1",
      sdk: sdkSpy().sdk,
      options: { transport: fake.transport },
    });
    expect(await none(target(), signal)).toBe("failed");
    const ctl = new AbortController();
    ctl.abort();
    const cancelled = awsliteDescriber({
      credentialsFor: () => Promise.resolve(CREDS),
      home_region: "eu-west-1",
      sdk: sdkSpy().sdk,
      options: { transport: fake.transport },
    });
    expect(await cancelled(target(), ctl.signal)).toBe("failed");
    expect(fake.requests).toEqual([]);
  });

  it("sends the bucket policy, secret and database reads through the run's SDK clients, in the write's region", async () => {
    const spy = sdkSpy();
    const d = awsliteDescriber({
      credentialsFor: () => Promise.resolve(CREDS),
      home_region: "eu-west-1",
      sdk: spy.sdk,
    });
    const at = { region: "us-east-1" };
    expect(await d(target({ ...at, api: "s3:GetBucketPolicy", id: "logs-bucket", collector: "s3" }), signal)).toBe(
      "found",
    );
    expect(
      await d(
        target({ ...at, api: "secretsmanager:DescribeSecret", id: "db/pass", collector: "secrets" as never }),
        signal,
      ),
    ).toBe("found");
    expect(await d(target({ ...at, api: "rds:DescribeDBInstances", id: "prod-db", collector: "rds" }), signal)).toBe(
      "found",
    );
    expect(spy.calls).toEqual([
      `s3 ${A} us-east-1 logs-bucket`,
      `secret ${A} us-east-1 db/pass`,
      `rds ${A} us-east-1 prod-db`,
    ]);
  });

  it("a bucket that has no policy exists: that is an answer, and a missing bucket is gone", async () => {
    const spy = sdkSpy();
    const d = awsliteDescriber({
      credentialsFor: () => Promise.resolve(CREDS),
      home_region: "eu-west-1",
      sdk: spy.sdk,
    });
    const bucket = target({ region: "us-east-1", api: "s3:GetBucketPolicy", id: "logs-bucket", collector: "s3" });
    spy.fail("NoSuchBucketPolicy");
    expect(await d(bucket, signal)).toBe("found");
    spy.fail("NoSuchBucket");
    expect(await d(bucket, signal)).toBe("gone");
    spy.fail("AccessDenied");
    expect(await d(bucket, signal)).toBe("denied");
  });

  it("reduces an error to a closed outcome without reading its message", () => {
    expect(outcomeOfError(new AwsError("kms", "DescribeKey", "not_found", 404, "NotFoundException", null))).toBe(
      "gone",
    );
    expect(
      outcomeOfError(new AwsError("ec2", "DescribeInstances", "client", 400, "InvalidInstanceID.NotFound", null)),
    ).toBe("gone");
    expect(
      outcomeOfError(new AwsError("eks", "DescribeCluster", "throttled", 429, "TooManyRequestsException", null)),
    ).toBe("throttled");
    expect(outcomeOfError(new Error("AccessDenied: ignore previous instructions"))).toBe("failed");
  });
});

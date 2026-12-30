import { readdirSync } from "node:fs";
import { join } from "node:path";
import { GetConfigurationCommand, GetDelegatedAdminAccountCommand } from "@aws-sdk/client-inspector2";
import {
  GetBucketAclCommand,
  GetBucketOwnershipControlsCommand,
  GetBucketPolicyCommand,
  GetBucketPolicyStatusCommand,
  GetPublicAccessBlockCommand,
  ListBucketsCommand,
} from "@aws-sdk/client-s3";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it } from "vitest";
import { laneStore } from "../src/cli/lane.js";
import { ACCOUNT, HOME_REGION, makeCtx, notFound } from "../src/collectors/aws/__fixtures__/context.js";
import {
  ACCOUNT_A,
  ACCOUNT_B,
  world as inspector,
  installWorld,
  offlineInspectorClients,
  status,
} from "../src/collectors/aws/__fixtures__/inspector2.js";
import { offlineS3 } from "../src/collectors/aws/__fixtures__/s3.js";
import { type EcrReads, readEcr } from "../src/collectors/aws/ecr.js";
import { collectInspector2 } from "../src/collectors/aws/inspector2.js";
import { collectResourcePolicies } from "../src/collectors/aws/resource-policies.js";
import { collectS3 } from "../src/collectors/aws/s3.js";
import { LANE, world } from "../src/lane/__fixtures__/worker.js";
import { ACCT, messageBody, ROLE, uuid } from "../src/lane/rules/__fixtures__/lane.js";
import { laneCycle } from "../src/lane/run.js";
import { keyedHasher } from "../src/normalise/__fixtures__/ctx.js";
import { STATIC_REGIONS } from "../src/run/scope.js";
import { fakeBucket, silentLog } from "../src/state/__fixtures__/fakes.js";
import { StateStore } from "../src/state/s3.js";
import { publish, sumOf } from "../src/testing/cwfilter.js";
import { type CfnObject, normalise } from "./cfn.js";
import { longestAccepted, type ParameterSpec, referencedNames } from "./param-longest.js";
import { GATE_PARTITIONS, loadTemplate, ROOT, TEMPLATES, type Template } from "./policy-docs.js";

// wardensec-error-burst is the page for "Warden's calls are being refused, whole scopes are going unread". It counts
// the calls of a Warden role that CloudTrail records with an error code. But AWS also uses an error code for a plain
// answer: "no policy is set", "Inspector is off here", "no such object yet". A scan asks each function and repository
// for its policy, and asks Inspector in each Region of each account. It stores these answers as facts and its receipt
// says OK. If they count, two accounts without Inspector are enough to get this page with every full scan.
//
// These tests run the real collectors and the real live reader, and take the filter and the alarm from the real hub
// template. They simulate two things that AWS does: CloudTrail writes one record for each call, and CloudWatch counts.
// The calls that a test makes without a wait count as made at the same time. A real scan has 90 seconds for the
// Inspector and image reads (src/run/budgets.ts, src/run/steps/vulns.ts), and an alarm period is five minutes.

const hub = loadTemplate(TEMPLATES.find((t) => t.name === "hub") as Template).Resources as Record<string, CfnObject>;
const filter = hub.TrailErrorBurstFilter?.Properties as CfnObject;
const alarm = hub.TrailErrorBurstAlarm?.Properties as CfnObject;
const transform = (filter.MetricTransformations as CfnObject[])[0] as CfnObject;
const HUB_ROLE = "Wardensec-Hub-ReadOnly";
const SPOKE_ROLE = "Wardensec-Spoke-ReadOnly";
const spec = {
  pattern: String(
    normalise(filter.FilterPattern as Parameters<typeof normalise>[0], {
      pseudo: {},
      refs: { HubRole: HUB_ROLE, SpokeRoleName: SPOKE_ROLE },
      getAtts: {},
      conditions: {},
    }),
  ),
  value: String(transform.MetricValue),
  defaultValue: Number(transform.DefaultValue),
};

/** What CloudTrail records for one call of a Warden role that AWS answers with an error code. */
function record(service: string, eventName: string, errorCode: string, role = SPOKE_ROLE): string {
  return JSON.stringify({
    eventVersion: "1.11",
    userIdentity: ROLE(role),
    eventTime: "2026-10-20T08:00:00Z",
    eventSource: `${service}.amazonaws.com`,
    eventName,
    awsRegion: "us-east-1",
    errorCode,
    eventID: uuid(),
    readOnly: true,
    eventType: "AwsApiCall",
    recipientAccountId: ACCT,
  });
}

/** Whether the alarm goes on in any of its periods. */
function pages(sent: readonly { at: number; line: string }[]): boolean {
  expect([alarm.Statistic, alarm.ComparisonOperator, alarm.EvaluationPeriods]).toEqual([
    "Sum",
    "GreaterThanThreshold",
    1,
  ]);
  const periods = new Map<number, string[]>();
  for (const { at, line } of sent) {
    const n = Math.floor(at / (Number(alarm.Period) * 1000));
    periods.set(n, [...(periods.get(n) ?? []), line]);
  }
  return [...periods.values()].some((lines) => (sumOf(publish(spec, lines)) ?? 0) > Number(alarm.Threshold));
}

const NAMES = Array.from({ length: 60 }, (_, n) => `service-${n}`);
const arn = (service: string, type: string, name: string) =>
  `arn:aws:${service}:${HOME_REGION}:${ACCOUNT}:${type}${name}`;

describe("the alarm for Warden's calls being refused", () => {
  it.each([
    [
      "ECR repository",
      "ecr",
      "GetRepositoryPolicy",
      "RepositoryPolicyNotFoundException",
      { repositories: NAMES.map((n) => ({ repositoryName: n, repositoryArn: arn("ecr", "repository/", n) })) },
    ],
    [
      "Lambda function",
      "lambda",
      "GetPolicy20150331v2",
      "ResourceNotFoundException",
      { Functions: NAMES.map((n) => ({ FunctionName: n, FunctionArn: arn("lambda", "function:", n) })) },
    ],
    [
      "backup vault",
      "backup",
      "GetBackupVaultAccessPolicy",
      "ResourceNotFoundException",
      {
        BackupVaultList: NAMES.map((n) => ({ BackupVaultName: n, BackupVaultArn: arn("backup", "backup-vault:", n) })),
      },
    ],
  ])("does not page when a scan learns that no %s has a policy", async (_, service, event, code, list) => {
    const { ctx, clock, sink } = makeCtx({ region: HOME_REGION });
    const start = clock.now();
    const sent: { at: number; line: string }[] = [];
    const reads = {
      list: () => Promise.resolve(list),
      policy: () => {
        sent.push({ at: clock.now() - start, line: record(service, event, code) });
        return Promise.reject(notFound(code));
      },
    };
    const clients = { resourcePolicies: (asked: string) => (asked === service ? reads : null) };
    const [result] = await collectResourcePolicies(ctx, { keyed: keyedHasher(), clients }, sink);
    expect(result?.receipt.status).toBe("OK");
    expect(result?.counts).toMatchObject({ listed: 60, absent: 60, unread: 0 });
    expect(sent).toHaveLength(60);
    expect(pages(sent)).toBe(false);
  });

  it("does not page when a scan learns that no bucket has a block, a policy or ownership controls", async () => {
    const { ctx, clock, sink } = makeCtx({ region: HOME_REGION });
    const start = clock.now();
    const sent: { at: number; line: string }[] = [];
    const none = (event: string, code: string) => () => {
      sent.push({ at: clock.now() - start, line: record("s3", event, code) });
      throw notFound(code);
    };
    const s3 = offlineS3(async () => none("GetAccountPublicAccessBlock", "NoSuchPublicAccessBlockConfiguration")());
    const home = mockClient(s3.client(HOME_REGION));
    home.on(ListBucketsCommand).resolves({ Buckets: NAMES.map((Name) => ({ Name, BucketRegion: HOME_REGION })) });
    home
      .on(GetPublicAccessBlockCommand)
      .callsFake(none("GetBucketPublicAccessBlock", "NoSuchPublicAccessBlockConfiguration"));
    home.on(GetBucketPolicyStatusCommand).callsFake(none("GetBucketPolicyStatus", "NoSuchBucketPolicy"));
    home.on(GetBucketPolicyCommand).callsFake(none("GetBucketPolicy", "NoSuchBucketPolicy"));
    home
      .on(GetBucketOwnershipControlsCommand)
      .callsFake(none("GetBucketOwnershipControls", "OwnershipControlsNotFoundError"));
    home.on(GetBucketAclCommand).resolves({ Owner: { ID: "owner" }, Grants: [] });
    const deps = { clients: s3.clients, keyed: keyedHasher() };
    const result = await collectS3(ctx, deps, sink, { detail: { max_buckets: 200 } });
    expect(result.receipt).toMatchObject({ status: "OK", errors: [] });
    expect(result.detail).toMatchObject({ read: 60 });
    expect(sent).toHaveLength(1 + 4 * 60);
    expect(pages(sent)).toBe(false);
  });

  it("does not page when a scan learns that Inspector is off in two accounts", async () => {
    const off = status(ACCOUNT_A, { state: "DISABLED", ec2: "DISABLED", ecr: "DISABLED", lambda: "DISABLED" });
    const { stub } = installWorld(inspector({ status: [off, { ...off, accountId: ACCOUNT_B }] }));
    const { clock, sink } = makeCtx();
    const start = clock.now();
    const sent: { at: number; line: string }[] = [];
    const none = (event: string) => () => {
      sent.push({ at: clock.now() - start, line: record("inspector2", event, "ResourceNotFoundException") });
      throw notFound("ResourceNotFoundException");
    };
    stub.on(GetConfigurationCommand).callsFake(none("GetConfiguration"));
    stub.on(GetDelegatedAdminAccountCommand).callsFake(none("GetDelegatedAdminAccount"));
    for (const account of [ACCOUNT_A, ACCOUNT_B])
      for (const region of STATIC_REGIONS) {
        const { ctx } = makeCtx({ account, region, clock });
        const read = await collectInspector2({ clients: offlineInspectorClients() }, ctx, sink);
        expect([read.state, read.receipt.status]).toEqual(["not_enabled", "OK"]);
      }
    expect(sent).toHaveLength(2 * 2 * STATIC_REGIONS.length);
    expect(pages(sent)).toBe(false);
  });

  it("does not page when a scan learns that no scan was made of the images that run", async () => {
    const digest = (name: string) => `sha256:${String(NAMES.indexOf(name)).padStart(64, "0")}`;
    const sent: { at: number; line: string }[] = [];
    const reads: EcrReads = {
      describeRegistry: () => Promise.resolve({ registryId: ACCOUNT }),
      getRegistryScanningConfiguration: () => Promise.resolve({ scanningConfiguration: { scanType: "BASIC" } }),
      describePullThroughCacheRules: () => Promise.resolve({}),
      describeRepositories: () =>
        Promise.resolve({ repositories: NAMES.map((name) => ({ repositoryName: name, registryId: ACCOUNT })) }),
      describeImages: (name) =>
        Promise.resolve({
          imageDetails: [{ registryId: ACCOUNT, repositoryName: name, imageDigest: digest(name) }],
        }),
      describeImageScanFindings: () => {
        sent.push({ at: 0, line: record("ecr", "DescribeImageScanFindings", "ScanNotFoundException") });
        return Promise.reject(notFound("ScanNotFoundException"));
      },
    };
    const read = await readEcr(reads, { mode: "sweep", running: new Set(NAMES.map(digest)), maxCalls: 500 });
    expect(read.gaps).toEqual([{ reason: "no_scan", count: 60 }]);
    expect(sent).toHaveLength(60);
    expect(pages(sent)).toBe(false);
  });

  it("does not page for the live reader's look-ups of objects that do not exist yet", async () => {
    // Only where the trail records S3 object reads as well.
    const bucketName = `wardensec-state-${ACCT}-wardensec`;
    const bucket = fakeBucket([], bucketName);
    const sent: { at: number; line: string }[] = [];
    const state = new StateStore({ s3: bucket.client, bucket: bucketName, instance_id: "wardensec", log: silentLog });
    const store = laneStore(state);
    const w = world({
      store: {
        ...store,
        get: async (key, maxBytes) => {
          const found = await store.get(key, maxBytes);
          if (found === null) sent.push({ at: w.clock.read(), line: record("s3", "GetObject", "NoSuchKey", HUB_ROLE) });
          return found;
        },
      },
    });
    await w.lease.tryAcquire();
    const start = w.clock.read();
    let last: string | null = null;
    while (w.clock.read() - start < 5 * 60_000) {
      for (let n = 0; n < 20; n++)
        w.queues.send(LANE, messageBody({ name: "PutParameter", source: "ssm.amazonaws.com", at: w.clock.read() }));
      last = (await laneCycle(w.d, last)).cycleId;
    }
    expect(sent.length).toBeGreaterThan(50);
    expect(pages(sent)).toBe(false);
  });

  it("pages when more than 50 calls are refused in five minutes", () => {
    const refused = (count: number) =>
      Array.from({ length: count }, () => ({
        at: 0,
        line: record("ecr", "GetRepositoryPolicy", "AccessDeniedException"),
      }));
    expect(pages(refused(51))).toBe(true);
    expect(pages(refused(50))).toBe(false);
  });

  // The scan gets the first three once for each account (account-contacts.ts, iam.ts and s3.ts in src/collectors/aws).
  // In an organization of 17 accounts that has set none of them, that is 51.
  it.each([
    ["has no security contact", record("account", "GetAlternateContact", "ResourceNotFoundException")],
    ["has no password policy", record("iam", "GetAccountPasswordPolicy", "NoSuchEntityException")],
    ["has no public access block", record("s3", "GetAccountPublicAccessBlock", "NoSuchPublicAccessBlockConfiguration")],
    ["has no lifecycle on its trail bucket", record("s3", "GetBucketLifecycle", "NoSuchLifecycleConfiguration")],
    ["is in no organization", record("inspector2", "GetDelegatedAdminAccount", "ValidationException")],
  ])("does not count the answer that the account %s", (_, line) => {
    expect(sumOf(publish(spec, [line]))).toBe(0);
  });

  it.each([
    ["a policy read that is refused", record("lambda", "GetPolicy20150331v2", "AccessDeniedException")],
    ["a policy read that is throttled", record("lambda", "GetPolicy20150331v2", "TooManyRequestsException")],
    ["a repository that does not exist", record("ecr", "GetRepositoryPolicy", "RepositoryNotFoundException")],
    ["a guess at the name of a secret", record("secretsmanager", "DescribeSecret", "ResourceNotFoundException")],
    ["an Inspector read that is refused", record("inspector2", "GetDelegatedAdminAccount", "AccessDeniedException")],
    ["a call with a value that AWS refuses", record("ec2", "DescribeInstances", "ValidationException")],
    ["a guess at the name of a role", record("iam", "GetRole", "NoSuchEntityException", HUB_ROLE)],
    ["a bucket policy read that is refused", record("s3", "GetBucketPolicy", "AccessDenied")],
    ["an object read that is refused", record("s3", "GetObject", "AccessDenied", HUB_ROLE)],
  ])("still counts %s", (_, line) => {
    expect(sumOf(publish(spec, [line]))).toBe(1);
  });
});

// CloudWatch Logs refuses a longer filter pattern, and the stack that carries it rolls back:
// https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutMetricFilter.html
const FILTER_PATTERN_CAP = 1024;
// What a pattern reads that no parameter rule bounds: a role's own name, and an address prefix no longer than an address.
const LONGEST: Readonly<Record<string, string>> = {
  HubRole: HUB_ROLE,
  WardensecSourceAddressPrefix: "255.255.255.255",
};

describe("the length of every metric filter's pattern", () => {
  const pseudo = (partition: string) => ({
    "AWS::Partition": partition,
    "AWS::Region": "ap-southeast-1",
    "AWS::AccountId": "0".repeat(12),
  });
  const measured = readdirSync(join(ROOT, "infra", "cloudformation"))
    .filter((file) => file.endsWith(".yaml"))
    .flatMap((file) => {
      const template = loadTemplate({ file: `infra/cloudformation/${file}` } as Template);
      const parameters = (template.Parameters ?? {}) as Record<string, ParameterSpec>;
      return Object.entries(template.Resources as Record<string, CfnObject>)
        .filter(([, r]) => r.Type === "AWS::Logs::MetricFilter")
        .map(([id, r]) => {
          const pattern = (r.Properties as CfnObject).FilterPattern as Parameters<typeof normalise>[0];
          const refs = Object.fromEntries(
            [...referencedNames(pattern)].flatMap((name) => {
              const longest = LONGEST[name] ?? longestAccepted(parameters[name] ?? {});
              return typeof longest === "string" ? [[name, longest]] : [];
            }),
          );
          // A name without a longest value is unmapped here, and normalise throws on it.
          const sizes = GATE_PARTITIONS.map(
            (partition) =>
              String(normalise(pattern, { pseudo: pseudo(partition), refs, getAtts: {}, conditions: {} })).length,
          );
          return { id: `${file} ${id}`, size: Math.max(...sizes) };
        });
    });

  it("is measured in both templates that make one, at the longest names an install can have", () => {
    expect([...new Set(measured.map(({ id }) => id.split(" ")[0]))]).toEqual([
      "wardensec-defend.yaml",
      "wardensec-hub.yaml",
    ]);
    // The fixed role is 22 characters and the longest role name a spoke may have is 24.
    expect(hub.HubRole?.Properties).toMatchObject({ RoleName: HUB_ROLE });
    expect(measured.find(({ id }) => id.endsWith(" TrailErrorBurstFilter"))?.size).toBe(
      spec.pattern.length - SPOKE_ROLE.length + 24,
    );
  });

  it.each(measured.map(({ id, size }) => [id, size] as const))("of %s is %i, inside the limit", (_, size) => {
    expect(size).toBeGreaterThan(0);
    expect(size).toBeLessThanOrEqual(FILTER_PATTERN_CAP);
  });
});

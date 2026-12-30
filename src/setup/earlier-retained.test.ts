import { describe, expect, it, vi } from "vitest";
import type { HttpRequest, HttpResponse } from "../awslite/http.js";
import { regionalPriceSource } from "../footprint/list-prices.js";
import * as calls from "../install/aws-call.js";
import { SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { CREDENTIALS_PKG, resolveSetupCredentials } from "./credentials.js";
import {
  type EarlierRetainedResource,
  earlierCounts,
  earlierRetainedBrief,
  earlierRetainedCounts,
  earlierRetainedLines,
  priceEarlierResource,
  readEarlierRetained,
} from "./earlier-retained.js";
import type { WholePlan } from "./go-plan.js";
import { readGoPlanFacts } from "./go-plan-reads.js";

const ACCOUNT = "111122223333";
const REGION = "eu-central-1";
const CREDS = { accessKeyId: "ASIAEXAMPLE", secretAccessKey: "secret", sessionToken: "token" };

const jsonResponse = (body: unknown, status = 200): HttpResponse => ({
  status,
  headers: { "content-type": "application/x-amz-json-1.1" },
  body: Buffer.from(JSON.stringify(body)),
});

describe("earlier retained resources at plan time", () => {
  it("prices retained resource ARNs from the regional list-price schedule", () => {
    const key = priceEarlierResource(
      `arn:aws:kms:${REGION}:${ACCOUNT}:key/11111111-2222-3333-4444-555555555555`,
      REGION,
    );
    expect(key.kind).toBe("AWS::KMS::Key");
    expect(key.usd_month).toBe(1);
    expect(key.priceLine).toContain("$1.00 a month");

    const zone = priceEarlierResource("arn:aws:route53:::hostedzone/Z0123456789ABCDEF", REGION);
    expect(zone.kind).toBe("AWS::Route53::HostedZone");
    expect(zone.usd_month).toBe(0.5);
    expect(zone.priceLine).toContain("$0.50 a month");

    const bucket = priceEarlierResource(`arn:aws:s3:::wardensec-state-${ACCOUNT}-abcd2345`, REGION);
    expect(bucket.kind).toBe("AWS::S3::Bucket");
    expect(bucket.usd_month).toBe(0);
    expect(bucket.priceLine).toContain("no fixed charge");
  });

  it("runs the read-only tag search, drops deleted and current-install items, and prices each earlier retained resource", async () => {
    const seenTargets: string[] = [];
    const keyArn = `arn:aws:kms:${REGION}:${ACCOUNT}:key/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee`;
    const pendingKeyArn = `arn:aws:kms:${REGION}:${ACCOUNT}:key/11111111-bbbb-cccc-dddd-eeeeeeeeeeee`;
    const deniedKeyArn = `arn:aws:kms:${REGION}:${ACCOUNT}:key/22222222-bbbb-cccc-dddd-eeeeeeeeeeee`;
    const bucketArn = `arn:aws:s3:::wardensec-state-${ACCOUNT}-old23456`;
    const goneBucketArn = `arn:aws:s3:::wardensec-state-${ACCOUNT}-gone2345`;
    const currentBucketArn = `arn:aws:s3:::wardensec-state-${ACCOUNT}-curr2345`;
    const zoneArn = "arn:aws:route53:::hostedzone/Z0987654321FEDCBA";

    const transport = (req: HttpRequest): Promise<HttpResponse> => {
      const target = req.headers["x-amz-target"] ?? "";
      seenTargets.push(target);
      if (target === "ResourceGroupsTaggingAPI_20170126.GetResources") {
        const body = JSON.parse(new TextDecoder().decode(req.body)) as {
          TagFilters?: { Key?: string }[];
        };
        const filterKey = body.TagFilters?.[0]?.Key;
        if (filterKey === "wardensec:install" && req.host.includes(REGION)) {
          return Promise.resolve(
            jsonResponse({
              ResourceTagMappingList: [
                { ResourceARN: keyArn, Tags: [{ Key: "wardensec:install", Value: "old23456" }] },
                { ResourceARN: deniedKeyArn, Tags: [{ Key: "wardensec:install", Value: "old23456" }] },
                { ResourceARN: pendingKeyArn, Tags: [{ Key: "wardensec:install", Value: "old23456" }] },
                { ResourceARN: bucketArn, Tags: [{ Key: "wardensec:install", Value: "old23456" }] },
                { ResourceARN: goneBucketArn, Tags: [{ Key: "wardensec:install", Value: "gone2345" }] },
                { ResourceARN: currentBucketArn, Tags: [{ Key: "wardensec:install", Value: "curr2345" }] },
              ],
            }),
          );
        }
        if (filterKey === "wardensec:install-id" && req.host.includes("us-east-1")) {
          return Promise.resolve(
            jsonResponse({
              ResourceTagMappingList: [
                { ResourceARN: zoneArn, Tags: [{ Key: "wardensec:install-id", Value: "old23456" }] },
              ],
            }),
          );
        }
        return Promise.resolve(jsonResponse({ ResourceTagMappingList: [] }));
      }
      if (target === "TrentService.DescribeKey") {
        const body = JSON.parse(new TextDecoder().decode(req.body)) as { KeyId?: string };
        if (body.KeyId === deniedKeyArn) {
          return Promise.resolve(jsonResponse({ __type: "AccessDeniedException", message: "denied" }, 403));
        }
        if (body.KeyId === pendingKeyArn) {
          return Promise.resolve(
            jsonResponse({
              KeyMetadata: {
                Arn: pendingKeyArn,
                KeyState: "PendingDeletion",
                DeletionDate: Math.floor(Date.parse("2026-12-15T00:00:00Z") / 1000),
              },
            }),
          );
        }
        return Promise.resolve(jsonResponse({ KeyMetadata: { Arn: keyArn, KeyState: "Enabled" } }));
      }
      return Promise.resolve(jsonResponse({ __type: "AccessDeniedException", message: "not mocked" }, 400));
    };

    const sdk = sdkLoader({
      "s3:GetBucketTagging": (input) => {
        if (input.Bucket === `wardensec-state-${ACCOUNT}-gone2345`) throw new SdkError("NoSuchBucket", 404);
        return { TagSet: [{ Key: "wardensec:install", Value: "old23456" }] };
      },
    });

    const read = await readEarlierRetained({
      account: ACCOUNT,
      region: REGION,
      partition: "aws",
      credentials: CREDS,
      currentInstallId: "curr2345",
      loader: sdk.loader,
      transport,
      now: () => Date.parse("2026-12-01T00:00:00Z"),
    });

    // Read-only calls only: never a mutating action.
    expect(seenTargets.every((t) => t.endsWith(".GetResources") || t.endsWith(".DescribeKey"))).toBe(true);
    expect(sdk.calls.every((c) => ["GetBucketTagging", "ListObjectVersions"].includes(c.action))).toBe(true);

    expect(read.unread).toBeUndefined();
    expect(read.items.map((item) => item.arn)).toEqual([deniedKeyArn, keyArn, zoneArn, bucketArn]);
    const lines = earlierRetainedLines(read);
    const text = lines.join("\n");
    expect(text).toContain("Resources tagged wardensec:install-id or wardensec:install,");
    expect(text).toContain(`‹${keyArn}› (install old23456) · $1.00 a month`);
    expect(text).toContain(`‹${zoneArn}› (install old23456) · $0.50 a month`);
    expect(text).toContain(`‹${bucketArn}› (install old23456) · no fixed charge`);
    expect(text).toContain(`‹${deniedKeyArn}› (install old23456) · cost not known: its state could not be read`);
    expect(text).toContain(
      "Tagged resource subtotal: about $1.50 a month plus usage; left out 1 whose state could not be read",
    );
    expect(text).toContain(regionalPriceSource(REGION));
  });

  it("keeps a successful tag search when a different tag's second page is unread", async () => {
    const zone = "arn:aws:route53:::hostedzone/Z0123456789ABCDEF";
    const observed: string[] = [];
    const read = await readEarlierRetained({
      account: ACCOUNT,
      region: REGION,
      partition: "aws",
      credentials: CREDS,
      now: () => 0,
      transport: (request) => {
        const payload = JSON.parse(new TextDecoder().decode(request.body));
        const key = payload.TagFilters?.[0]?.Key;
        if (!request.host.includes(REGION)) return Promise.resolve(jsonResponse({ ResourceTagMappingList: [] }));
        observed.push(`${key} ${payload.PaginationToken ?? ""}`);
        if (key === "wardensec:install-id") {
          return Promise.resolve(
            jsonResponse({
              ResourceTagMappingList: [{ ResourceARN: zone, Tags: [{ Key: key, Value: "old23456" }] }],
            }),
          );
        }
        if (payload.PaginationToken === "next")
          return Promise.resolve(jsonResponse({ __type: "AccessDeniedException" }, 403));
        return Promise.resolve(jsonResponse({ PaginationToken: "next", ResourceTagMappingList: [] }));
      },
    });
    expect(observed).toEqual(["wardensec:install-id ", "wardensec:install ", "wardensec:install next"]);
    expect(read.items).toMatchObject([{ arn: zone, usd_month: 0.5 }]);
    expect(read.unread).toContain("wardensec:install");
    expect(earlierRetainedLines(read).join(" ")).toContain("Not read");
  });
});

it("runs the tag search only in the planner's own session", async () => {
  const resolved = await resolveSetupCredentials({
    env: { AWS_REGION: REGION },
    isTTY: false,
    loader: (pkg) =>
      pkg === CREDENTIALS_PKG
        ? Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve(CREDS) })
        : Promise.reject(new Error(pkg)),
  });
  if (!resolved.ok) throw new Error(resolved.failure.message);
  const plan: WholePlan = {
    v: 1,
    release: "v0.1.0-test",
    release_sha256: "a".repeat(64),
    acts_sha256: "b".repeat(64),
    account: ACCOUNT,
    region: REGION,
    watch_scope: "this-account",
    organization_id: "",
    acts: [],
    usd_per_month: 0,
  };
  const ground = { aws: recordingAws({}), account: ACCOUNT, session: resolved.session };
  const zone = "arn:aws:route53:::hostedzone/Z0123456789ABCDEF";
  const mappings = {
    ResourceTagMappingList: [{ ResourceARN: zone, Tags: [{ Key: "wardensec:install", Value: "old23456" }] }],
  };
  const planner = await readGoPlanFacts(
    { ...ground, arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/setup` },
    { awsTransport: () => Promise.resolve(jsonResponse(mappings)) },
    plan,
    undefined,
    () => 0,
  );
  expect(planner.earlierRetained?.items).toMatchObject([{ arn: zone, usd_month: 0.5 }]);

  const installer = await readGoPlanFacts(
    { ...ground, arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Installer/setup` },
    {
      awsTransport: () => {
        throw new Error("Installer must not send a tagging request");
      },
    },
    plan,
    undefined,
    () => 0,
  );
  expect(installer.earlierRetained).toBeUndefined();
});

it.each([
  "known",
  "never held",
  "state never held",
  "wrong status",
  "wrong code",
  "missing",
  "denied",
  "partial",
  "empty",
  "unread",
  "malformed",
  "held",
  "hold unread",
])("reads the last lock date only from complete earlier bucket evidence (%s)", async (mode) => {
  const id = "old23456";
  const bucket =
    mode === "state never held" ? `wardensec-state-${ACCOUNT}-${id}` : `wardensec-authority-${ACCOUNT}-${id}-g01`;
  const arn = `arn:aws:s3:::${bucket}`;
  const sdk = sdkLoader({
    "s3:GetBucketTagging": () => {
      if (mode === "unread") throw new SdkError("AccessDenied", 403);
      return { TagSet: [{ Key: "wardensec:install", Value: id }] };
    },
    "s3:ListObjectVersions": () => ({
      Name: bucket,
      IsTruncated: mode === "partial",
      ...(mode === "partial" ? { NextKeyMarker: "record", NextVersionIdMarker: "v2" } : {}),
      Versions: mode === "empty" ? [] : ["v1", "v2"].map((VersionId) => ({ Key: "record", VersionId })),
    }),
    "s3:GetObjectRetention": (input) => {
      if (input.VersionId === "v2" && mode === "denied") throw new SdkError("AccessDenied", 403);
      if (input.VersionId === "v2" && mode === "missing") return {};
      return {
        Retention: {
          Mode: "COMPLIANCE",
          RetainUntilDate:
            mode === "malformed"
              ? "bad"
              : new Date(input.VersionId === "v1" ? "2036-01-01T00:00:00Z" : "2036-02-01T00:00:00Z"),
        },
      };
    },
    "s3:GetObjectLegalHold": () => {
      if (mode.endsWith("never held")) throw new SdkError("NoSuchObjectLockConfiguration", 404);
      if (mode === "wrong status") throw new SdkError("NoSuchObjectLockConfiguration", 403);
      if (mode === "wrong code") throw new SdkError("NoSuchVersion", 404);
      if (mode === "hold unread") throw new SdkError("AccessDenied", 403);
      return { LegalHold: { Status: mode === "held" ? "ON" : "OFF" } };
    },
  });
  const read = await readEarlierRetained({
    account: ACCOUNT,
    region: REGION,
    partition: "aws",
    credentials: CREDS,
    loader: sdk.loader,
    transport: async () =>
      jsonResponse({
        ResourceTagMappingList: [
          {
            ResourceARN: arn,
            Tags: [
              { Key: "wardensec:install", Value: id },
              { Key: "wardensec:install-id", Value: id },
            ],
          },
        ],
      }),
    now: () => 0,
  });
  const text = earlierRetainedLines(read).join(" ");
  expect(text).toContain(arn);
  expect(text).toContain("ten years");
  expect(text).toContain("warden footprint --after-uninstall");
  expect(text).toContain(
    mode === "known" || mode.endsWith("never held") || mode === "held"
      ? "2036-02-01T00:00:00.000Z"
      : "lock end unknown",
  );
  if (mode === "held") expect(text).toContain("legal hold");
  if (mode === "partial") expect(sdk.calls.map((c) => c.action)).toEqual(["GetBucketTagging", "ListObjectVersions"]);
  if (mode === "known") {
    expect(sdk.calls.map((c) => c.action)).toEqual([
      "GetBucketTagging",
      "ListObjectVersions",
      "GetObjectRetention",
      "GetObjectLegalHold",
      "GetObjectRetention",
      "GetObjectLegalHold",
    ]);
    for (const call of sdk.calls) expect(call.input).toMatchObject({ Bucket: bucket, ExpectedBucketOwner: ACCOUNT });
  }
  if (mode === "denied") expect(text).not.toContain("2036-01");
});

describe("resources that stand and resources nobody could check", () => {
  const read = (standing: number, unchecked: number) => ({
    region: REGION,
    items: Array.from({ length: standing + unchecked }, (_, i): EarlierRetainedResource => {
      const arn = `arn:aws:kms:${REGION}:${ACCOUNT}:key/${i}`;
      const priced = priceEarlierResource(arn, REGION);
      return i < standing
        ? { arn, ...priced }
        : {
            arn,
            ...priced,
            usd_month: null,
            priceLine: "cost not known: its state could not be read",
            stateUnread: true,
          };
    }),
  });

  it.each([
    [0, 6, "6 could not be checked, so their state and cost are not known", "6 could not be checked"],
    [
      2,
      4,
      "2 still stand, about $2.00 a month plus usage; 4 could not be checked, so their state and cost are not known",
      "2 still stand, about $2.00 a month plus usage; 4 could not be checked",
    ],
    [
      1,
      1,
      "1 still stands, about $1.00 a month plus usage; 1 could not be checked, so its state and cost are not known",
      "1 still stands, about $1.00 a month plus usage; 1 could not be checked",
    ],
    [6, 0, "6 still stand, about $6.00 a month plus usage", "6 still stand, about $6.00 a month plus usage"],
  ])("counts %i standing and %i unchecked apart", (standing, unchecked, brief, counts) => {
    const items = read(standing, unchecked);
    expect(earlierRetainedBrief(items)).toEqual([
      `Earlier installation resources: ${brief}. Names, prices and locks are in the full plan.`,
    ]);
    expect(earlierRetainedCounts(items)).toEqual([`Earlier installs: ${counts} (see the full plan).`]);
    const found = earlierCounts(items);
    expect([found.standing.length, found.unchecked.length]).toEqual([standing, unchecked]);
    if (standing === 0) expect(earlierRetainedBrief(items).join(" ")).not.toMatch(/still stand/);
  });
});

it("rejects a truncated page even if a listing helper returns it intact", async () => {
  const { earlierBucketLock } = await import("../footprint/survivor-report.js");
  const bucket = `wardensec-state-${ACCOUNT}-old23456`;
  const aws = recordingAws({
    "s3:GetObjectRetention": () => ({
      Retention: { Mode: "COMPLIANCE", RetainUntilDate: new Date("2036-02-01T00:00:00Z") },
    }),
    "s3:GetObjectLegalHold": () => ({ LegalHold: { Status: "OFF" } }),
  });
  vi.spyOn(calls, "callAllPages").mockResolvedValueOnce([
    {
      Name: bucket,
      IsTruncated: true,
      NextKeyMarker: "record",
      NextVersionIdMarker: "v2",
      Versions: [{ Key: "record", VersionId: "v2" }],
    },
  ]);
  expect(await earlierBucketLock(aws, ACCOUNT, bucket, REGION)).toBe("lock end unknown");
  expect(aws.calls).toEqual([]);
});

it("never reads versions outside exact earlier state and authority bucket names", async () => {
  const id = "old23456";
  const names = [
    `wardensec-authority-${ACCOUNT}-${id}-g01x`,
    `wardensec-authority-${ACCOUNT}-${id}`,
    `wardensec-state-${ACCOUNT}-${id}-other`,
    `wardensec-state-${ACCOUNT}-abcd2345`,
    `wardensec-state-000000000000-${id}`,
    `wardensec-edge-logs-${ACCOUNT}-${id}`,
  ];
  const sdk = sdkLoader({ "s3:GetBucketTagging": () => ({ TagSet: [{ Key: "wardensec:install", Value: id }] }) });
  const read = await readEarlierRetained({
    account: ACCOUNT,
    region: REGION,
    partition: "aws",
    credentials: CREDS,
    loader: sdk.loader,
    now: () => 0,
    transport: async () =>
      jsonResponse({
        ResourceTagMappingList: names.map((name) => ({
          ResourceARN: `arn:aws:s3:::${name}`,
          Tags: [
            { Key: "wardensec:install", Value: id },
            { Key: "wardensec:install-id", Value: id },
          ],
        })),
      }),
  });
  expect(read.items).toHaveLength(names.length);
  expect(sdk.calls.map((c) => c.action)).toEqual(names.map(() => "GetBucketTagging"));
});

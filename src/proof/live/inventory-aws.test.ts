import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { answer, Fake, jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { QUERY_COLUMNS } from "../lake.js";
import { recordsBucket } from "../module/names.js";
import type { EstateAccess } from "./estate.js";
import type { KubeRef } from "./inventory.js";
import { awsInventoryReads } from "./inventory-aws.js";

const HUB = "111122223333";
const MEMBER = "444455556666";
const RUN = "r7k2m9qa";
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

const named = (name: string): Error => Object.assign(new Error(name), { name });
const labelled: KubeRef[] = [
  { cluster: "c", kind: "Pod", namespace: "ns", name: "p", labels: { "wardensec-proof": RUN } },
];
const reads = (e: EstateAccess, over: Partial<Parameters<typeof awsInventoryReads>[1]> = {}) =>
  awsInventoryReads(e, {
    anchor: "lake",
    accounts: [MEMBER],
    kube: () => ({ labelled: () => Promise.resolve(labelled) }),
    ...over,
  });
const READ_ONLY = /\.(Describe|Get|List|Head)/;

describe("the lister's AWS reads", () => {
  it("lists the tagged resources through the Tagging API on the run tag, page by page", async () => {
    const { estate } = fakeEstate({});
    const fake = new Fake((_req, n) =>
      jsonAnswer(
        n === 0
          ? {
              ResourceTagMappingList: [{ ResourceARN: "arn:aws:s3:::wdp-r7k2m9qa-b1", Tags: [] }],
              PaginationToken: "next",
            }
          : {
              ResourceTagMappingList: [{ ResourceARN: "arn:aws:sqs:eu-west-1:444455556666:wdp-r7k2m9qa-q", Tags: [] }],
              PaginationToken: "",
            },
        200,
        "application/x-amz-json-1.1",
      ),
    );
    const got = await reads(estate, { transport: fake.transport }).tagged(MEMBER, "eu-west-1", RUN);
    expect(got).toEqual(["arn:aws:s3:::wdp-r7k2m9qa-b1", "arn:aws:sqs:eu-west-1:444455556666:wdp-r7k2m9qa-q"]);
    expect(fake.json(0).TagFilters).toEqual([{ Key: "wardensec-proof", Values: [RUN] }]);
  });

  it("lists the proof path's roles and users with their run tags, the OIDC providers and the event data stores", async () => {
    const { estate, calls } = fakeEstate({
      "iam.ListRolesCommand": (i) => {
        expect(i.PathPrefix).toBe("/wardensec-proof/");
        return {
          Roles: [
            { Arn: `arn:aws:iam::${MEMBER}:role/wardensec-proof/foothold-${RUN}-1`, RoleName: `foothold-${RUN}-1` },
          ],
        };
      },
      "iam.ListRoleTagsCommand": () => ({ Tags: [{ Key: "wardensec-proof", Value: RUN }] }),
      "iam.ListUsersCommand": () => ({
        Users: [{ Arn: `arn:aws:iam::${MEMBER}:user/wardensec-proof/u`, UserName: "u" }],
      }),
      "iam.ListUserTagsCommand": () => ({ Tags: [] }),
      "iam.ListOpenIDConnectProvidersCommand": () => ({
        OpenIDConnectProviderList: [{ Arn: `arn:aws:iam::${MEMBER}:oidc-provider/x` }],
      }),
      "iam.ListOpenIDConnectProviderTagsCommand": () => ({ Tags: [{ Key: "wardensec-proof", Value: RUN }] }),
      "cloudtrail.ListEventDataStoresCommand": () => ({
        EventDataStores: [
          {
            EventDataStoreArn: `arn:aws:cloudtrail:eu-west-1:${MEMBER}:eventdatastore/s1`,
            Name: `wardensec-proof-${RUN}`,
            Status: "ENABLED",
          },
        ],
      }),
      "cloudtrail.ListTagsCommand": () => ({
        ResourceTagList: [{ TagsList: [{ Key: "wardensec-proof", Value: RUN }] }],
      }),
    });
    const r = reads(estate);
    expect(await r.principals(MEMBER)).toEqual([
      { arn: `arn:aws:iam::${MEMBER}:role/wardensec-proof/foothold-${RUN}-1`, run_tag: RUN },
      { arn: `arn:aws:iam::${MEMBER}:user/wardensec-proof/u`, run_tag: null },
    ]);
    expect(await r.oidcProviders(MEMBER)).toEqual([{ arn: `arn:aws:iam::${MEMBER}:oidc-provider/x`, run_tag: RUN }]);
    expect(await r.stores(MEMBER, "eu-west-1")).toEqual([
      {
        arn: `arn:aws:cloudtrail:eu-west-1:${MEMBER}:eventdatastore/s1`,
        name: `wardensec-proof-${RUN}`,
        status: "ENABLED",
        run_tag: RUN,
      },
    ]);
    expect(calls.every((c) => READ_ONLY.test(c))).toBe(true);
  });

  it("hands the cluster listing to the cluster's own client", async () => {
    const { estate } = fakeEstate({});
    expect(await reads(estate).labelled("c", RUN)).toEqual(labelled);
  });
});

describe("whether a resource still exists", () => {
  const roleArn = `arn:aws:iam::${MEMBER}:role/wardensec-proof/foothold-${RUN}-1`;

  it("reads an IAM role as there with its creation time, and a NoSuchEntity as gone", async () => {
    const there = fakeEstate({
      "iam.GetRoleCommand": () => ({ Role: { CreateDate: new Date("2026-11-02T01:00:00Z") } }),
    });
    expect(await reads(there.estate).describe(roleArn)).toEqual({
      exists: true,
      created_at: "2026-11-02T01:00:00.000Z",
    });
    const gone = fakeEstate({
      "iam.GetRoleCommand": () => {
        throw named("NoSuchEntity");
      },
    });
    expect(await reads(gone.estate).describe(roleArn)).toEqual({ exists: false, created_at: null });
    const denied = fakeEstate({
      "iam.GetRoleCommand": () => {
        throw named("AccessDenied");
      },
    });
    await expect(reads(denied.estate).describe(roleArn)).rejects.toThrow();
  });

  it("asks every scope account for a bucket and calls it gone only when each says it is not there", async () => {
    const accounts: string[] = [];
    const { estate } = fakeEstate({
      "s3.HeadBucketCommand": (_i, account) => {
        accounts.push(account);
        throw named("NotFound");
      },
    });
    expect(
      await reads(estate, { accounts: [MEMBER, "210987654321"] }).describe("arn:aws:s3:::wdp-r7k2m9qa-b1"),
    ).toEqual({
      exists: false,
      created_at: null,
    });
    expect(accounts).toEqual([MEMBER, "210987654321"]);
    const there = fakeEstate({
      "s3.HeadBucketCommand": () => ({}),
      "s3.ListBucketsCommand": () => ({
        Buckets: [{ Name: "wdp-r7k2m9qa-b1", CreationDate: new Date("2026-11-02T00:00:00Z") }],
      }),
    });
    expect(await reads(there.estate).describe("arn:aws:s3:::wdp-r7k2m9qa-b1")).toEqual({
      exists: true,
      created_at: "2026-11-02T00:00:00.000Z",
    });
    // a bucket that answers forbidden is somebody's, so it is not gone.
    const forbidden = fakeEstate({
      "s3.HeadBucketCommand": () => {
        throw named("Forbidden");
      },
    });
    expect((await reads(forbidden.estate).describe("arn:aws:s3:::wdp-r7k2m9qa-b1")).exists).toBe(true);
  });

  it("calls a secret awaiting deletion and a stopped task gone, and a live one there", async () => {
    const secret = `arn:aws:secretsmanager:eu-west-1:${MEMBER}:secret:wdp-r7k2m9qa-s1-AbCdEf`;
    const { estate } = fakeEstate({
      "secretsmanager.DescribeSecretCommand": () => ({ DeletedDate: new Date() }),
      "ecs.DescribeTasksCommand": (i) => ({
        tasks: [
          {
            lastStatus: i.tasks instanceof Array && i.tasks[0] === "t1" ? "STOPPED" : "RUNNING",
            createdAt: new Date("2026-11-02T03:00:00Z"),
          },
        ],
      }),
    });
    const r = reads(estate);
    expect((await r.describe(secret)).exists).toBe(false);
    expect((await r.describe(`arn:aws:ecs:eu-west-1:${MEMBER}:task/wardensec-proof/t1`)).exists).toBe(false);
    expect(await r.describe(`arn:aws:ecs:eu-west-1:${MEMBER}:task/wardensec-proof/t2`)).toEqual({
      exists: true,
      created_at: "2026-11-02T03:00:00.000Z",
    });
  });

  it("asks SQS and DynamoDB through awslite, and takes a kind it cannot describe to still be there", async () => {
    const { estate } = fakeEstate({});
    const sqsGone = new Fake(() =>
      answer(400, JSON.stringify({ __type: "QueueDoesNotExist" }), {
        "content-type": "application/x-amz-json-1.0",
        "x-amzn-ErrorType": "QueueDoesNotExist",
      }),
    );
    expect(
      await reads(estate, { transport: sqsGone.transport }).describe(`arn:aws:sqs:eu-west-1:${MEMBER}:wdp-r7k2m9qa-q`),
    ).toEqual({
      exists: false,
      created_at: null,
    });
    const ddb = new Fake(() =>
      jsonAnswer(
        { Table: { TableStatus: "ACTIVE", CreationDateTime: 1_788_000_000 } },
        200,
        "application/x-amz-json-1.0",
      ),
    );
    expect(
      await reads(estate, { transport: ddb.transport }).describe(
        `arn:aws:dynamodb:eu-west-1:${MEMBER}:table/wdp-r7k2m9qa-t`,
      ),
    ).toEqual({
      exists: true,
      created_at: "2026-08-29T10:40:00.000Z",
    });
    // a service this file does not describe is counted, never passed for gone.
    expect(await reads(estate).describe(`arn:aws:glue:eu-west-1:${MEMBER}:database/x`)).toEqual({
      exists: true,
      created_at: null,
    });
  });
});

describe("the run's CloudTrail rows", () => {
  const csv = (rows: string[][]): Buffer =>
    gzipSync(
      Buffer.from(
        [QUERY_COLUMNS.join(","), ...rows.map((r) => r.map((c) => `"${c.replaceAll('"', '""')}"`).join(","))].join(
          "\n",
        ),
      ),
    );
  const row = (over: Record<string, string> = {}): string[] => {
    const base: Record<string, string> = {
      eventID: "e1",
      eventTime: "2026-11-02T04:00:00Z",
      eventSource: "s3.amazonaws.com",
      eventName: "CreateBucket",
      awsRegion: "eu-west-1",
      recipientAccountId: MEMBER,
      requestID: "r1",
      eventCategory: "Management",
      readOnly: "false",
      errorCode: "",
      userIdentity: JSON.stringify({ arn: `arn:aws:iam::${MEMBER}:user/wardensec-proof/u` }),
      resources: "[]",
      requestParameters: JSON.stringify({ bucketName: "wdp-r7k2m9qa-b1" }),
      responseElements: "null",
      ...over,
    };
    return QUERY_COLUMNS.map((c) => base[c] ?? "");
  };
  const lakeEstate = (files: Record<string, Buffer>) =>
    fakeEstate({
      "s3.ListObjectsV2Command": (i) => ({
        Contents: Object.keys(files)
          .filter((k) => k.startsWith(String(i.Prefix)))
          .map((Key) => ({ Key })),
        IsTruncated: false,
      }),
      "s3.GetObjectCommand": (i) => ({ Body: { transformToByteArray: () => Promise.resolve(files[String(i.Key)]) } }),
    });
  const scope = {
    run: RUN,
    accounts: [MEMBER],
    regions: ["eu-west-1"],
    clusters: [],
    not_before: "2026-11-02T00:00:00Z",
  };

  it("reads the saved Lake results from the records bucket, the nested columns as JSON", async () => {
    expect(recordsBucket(HUB, "us-east-1")).toContain(HUB);
    const { estate } = lakeEstate({ [`lake/${RUN}/${MEMBER}/q1/result_1.csv.gz`]: csv([row()]) });
    const rows = (await reads(estate).rows(scope)) as Record<string, unknown>[];
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      eventName: "CreateBucket",
      userIdentity: { arn: `arn:aws:iam::${MEMBER}:user/wardensec-proof/u` },
      requestParameters: { bucketName: "wdp-r7k2m9qa-b1" },
    });
  });

  it("refuses an account with no saved results and an event column that is not JSON, rather than call the run clean", async () => {
    const none = lakeEstate({});
    await expect(reads(none.estate).rows(scope)).rejects.toThrow(/no saved Lake results/);
    const bad = lakeEstate({ [`lake/${RUN}/${MEMBER}/q1/result_1.csv.gz`]: csv([row({ userIdentity: "{not json" })]) });
    await expect(reads(bad.estate).rows(scope)).rejects.toThrow(/not JSON/);
  });

  it("reads a trail-anchored run's proof-principal events from the trail files and keeps no others", async () => {
    const { estate } = fakeEstate({});
    const log = gzipSync(
      Buffer.from(
        JSON.stringify({
          Records: [
            {
              eventID: "a",
              userIdentity: { arn: `arn:aws:iam::${MEMBER}:user/wardensec-proof/u` },
              eventName: "CreateBucket",
            },
            { eventID: "b", userIdentity: { arn: `arn:aws:iam::${MEMBER}:user/alice` }, eventName: "CreateBucket" },
          ],
        }),
      ),
    );
    const day = new Date().toISOString().slice(0, 10).replaceAll("-", "/");
    const trail = {
      trail: () => Promise.resolve({ name: "t", bucket: "tb", prefix: null, org_id: null, validation: true }),
      prefixes: () => Promise.resolve([`AWSLogs/${MEMBER}/CloudTrail/eu-west-1/`]),
      objects: (_b: string, p: string) =>
        Promise.resolve(
          p.endsWith(`${day}/`)
            ? [{ key: `${p}f.json.gz`, size: log.length, last_modified: new Date().toISOString() }]
            : [],
        ),
      get: () => Promise.resolve(log),
    };
    const rows = (await reads(estate, { anchor: "trail", trail }).rows({
      ...scope,
      not_before: new Date(Date.now() - 3_600_000).toISOString(),
    })) as { eventID: string }[];
    expect(rows.map((r) => r.eventID)).toEqual(["a"]);
    await expect(reads(estate, { anchor: "trail" }).rows(scope)).rejects.toThrow(/no trail read/);
  });
});

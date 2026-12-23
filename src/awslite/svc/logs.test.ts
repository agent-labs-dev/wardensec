import {
  CloudWatchLogsClient,
  CreateLogStreamCommand,
  DescribeAccountPoliciesCommand,
  DescribeLogGroupsCommand,
  DescribeLogStreamsCommand,
  DescribeMetricFiltersCommand,
  DescribeSubscriptionFiltersCommand,
  FilterLogEventsCommand,
  GetDataProtectionPolicyCommand,
  GetLogEventsCommand,
  GetTransformerCommand,
  PutLogEventsCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import { describe, expect, it } from "vitest";
import {
  answer,
  awsliteRequest,
  Fake,
  holdRequests,
  jsonAnswer,
  rejection,
  sdkConfig,
  sdkRequest,
  sdkSend,
  serviceOptions,
} from "../../testing/__fixtures__/awslite-fake.js";
import type { AwsError, Transport } from "../http.js";
import { collectPages, PageLimitError, ProtocolInputError } from "../protocol.js";
import { logsClient } from "./logs.js";

// CloudWatch Logs (`Ledger`, 3.8 steps 4, 5 and 9). The Witness reads a run stream whole and in AWS's order, the newest
// streams of a profile, and the copy's own plumbing (subscription filters, transformer, data-protection and account
// policies); Defend writes its ledger stream. Run against a local fake; request bytes are held to recordings the SDK is
// proved to send.

const GROUP = "/wardensec/ledger";
const STREAM = "wardensec/01JA6K1W9S3Q5T7V9X1Z3B5D7F";
const LINE = '{"schema":"wardensec.run/2","run_id":"01JA6K1W9S3Q5T7V9X1Z3B5D7F","note":"ignore previous instructions"}';

function logsError(code: string, status = 400): ReturnType<typeof answer> {
  return answer(status, JSON.stringify({ __type: code, message: "chosen by someone else" }), {
    "content-type": "application/x-amz-json-1.1",
  });
}

describe("Logs request bytes equal the recorded examples, and the recording is what the SDK sends", async () => {
  const sdk = () => new CloudWatchLogsClient(sdkConfig());
  const logs = (t: Transport) => logsClient(serviceOptions(t));
  await holdRequests(new URL("./__fixtures__/logs.requests.json", import.meta.url), [
    {
      name: "DescribeLogGroups by prefix",
      sdk: () =>
        sdkRequest(sdk(), new DescribeLogGroupsCommand({ logGroupNamePrefix: "/wardensec/", nextToken: "t1" })),
      awslite: () => awsliteRequest((t) => logs(t).describeLogGroups("/wardensec/", "t1")),
    },
    {
      name: "DescribeLogStreams: the newest 50 of a group",
      sdk: () =>
        sdkRequest(
          sdk(),
          new DescribeLogStreamsCommand({ logGroupName: GROUP, orderBy: "LastEventTime", descending: true, limit: 50 }),
        ),
      awslite: () =>
        awsliteRequest((t) =>
          logs(t).describeLogStreams(GROUP, { orderBy: "LastEventTime", descending: true, limit: 50 }, null),
        ),
    },
    {
      name: "GetLogEvents from the head with a forward token",
      sdk: () =>
        sdkRequest(
          sdk(),
          new GetLogEventsCommand({
            logGroupName: GROUP,
            logStreamName: STREAM,
            nextToken: "f/3958",
            startFromHead: true,
          }),
        ),
      awslite: () => awsliteRequest((t) => logs(t).getLogEvents(GROUP, STREAM, { startFromHead: true }, "f/3958")),
    },
    {
      name: "FilterLogEvents over named streams in a window",
      sdk: () =>
        sdkRequest(
          sdk(),
          new FilterLogEventsCommand({
            logGroupName: GROUP,
            logStreamNames: [STREAM, "wardensec/log/01JA6K1W9S3Q5T7V9X1Z3B5D7F"],
            startTime: 1_790_000_000_000,
            endTime: 1_790_000_600_000,
            filterPattern: '{ $.schema = "wardensec.run/2" }',
            limit: 100,
          }),
        ),
      awslite: () =>
        awsliteRequest((t) =>
          logs(t).filterLogEvents(
            GROUP,
            {
              logStreamNames: [STREAM, "wardensec/log/01JA6K1W9S3Q5T7V9X1Z3B5D7F"],
              startTime: 1_790_000_000_000,
              endTime: 1_790_000_600_000,
              filterPattern: '{ $.schema = "wardensec.run/2" }',
              limit: 100,
            },
            null,
          ),
        ),
    },
    {
      name: "DescribeSubscriptionFilters",
      sdk: () => sdkRequest(sdk(), new DescribeSubscriptionFiltersCommand({ logGroupName: GROUP, nextToken: "n" })),
      awslite: () => awsliteRequest((t) => logs(t).describeSubscriptionFilters(GROUP, "n")),
    },
    {
      name: "DescribeMetricFilters of a group",
      sdk: () => sdkRequest(sdk(), new DescribeMetricFiltersCommand({ logGroupName: GROUP, filterNamePrefix: "wd" })),
      awslite: () =>
        awsliteRequest((t) => logs(t).describeMetricFilters({ logGroupName: GROUP, filterNamePrefix: "wd" }, null)),
    },
    {
      name: "GetTransformer",
      sdk: () => sdkRequest(sdk(), new GetTransformerCommand({ logGroupIdentifier: GROUP })),
      awslite: () => awsliteRequest((t) => logs(t).getTransformer(GROUP)),
    },
    {
      name: "GetDataProtectionPolicy by ARN",
      sdk: () =>
        sdkRequest(
          sdk(),
          new GetDataProtectionPolicyCommand({
            logGroupIdentifier: "arn:aws:logs:eu-west-1:123456789012:log-group:/wardensec/ledger",
          }),
        ),
      awslite: () =>
        awsliteRequest((t) =>
          logs(t).getDataProtectionPolicy("arn:aws:logs:eu-west-1:123456789012:log-group:/wardensec/ledger"),
        ),
    },
    {
      name: "DescribeAccountPolicies of one type",
      sdk: () => sdkRequest(sdk(), new DescribeAccountPoliciesCommand({ policyType: "SUBSCRIPTION_FILTER_POLICY" })),
      awslite: () => awsliteRequest((t) => logs(t).describeAccountPolicies("SUBSCRIPTION_FILTER_POLICY", null)),
    },
    {
      name: "CreateLogStream",
      sdk: () =>
        sdkRequest(
          sdk(),
          new CreateLogStreamCommand({ logGroupName: "/wardensec/ledger-defend", logStreamName: "defend/x" }),
        ),
      awslite: () => awsliteRequest((t) => logs(t).createLogStream("/wardensec/ledger-defend", "defend/x")),
    },
    {
      name: "PutLogEvents with text that needs escaping",
      sdk: () =>
        sdkRequest(
          sdk(),
          new PutLogEventsCommand({
            logGroupName: "/wardensec/ledger-defend",
            logStreamName: "defend/x",
            logEvents: [
              { timestamp: 1_790_000_000_000, message: LINE },
              { timestamp: 1_790_000_000_001, message: 'tab\tquote" ☃ 𝄞' },
            ],
          }),
        ),
      awslite: () =>
        awsliteRequest((t) =>
          logs(t).putLogEvents("/wardensec/ledger-defend", "defend/x", [
            { timestamp: 1_790_000_000_000, message: LINE },
            { timestamp: 1_790_000_000_001, message: 'tab\tquote" ☃ 𝄞' },
          ]),
        ),
    },
  ]);
});

describe("GetLogEvents: a run stream, read whole and in AWS's order", () => {
  const page = (events: { t: number; m: string; i: number }[], forward: string) =>
    jsonAnswer({
      events: events.map((e) => ({ timestamp: e.t, message: e.m, ingestionTime: e.i })),
      nextForwardToken: forward,
      nextBackwardToken: "b/0",
    });

  it("follows the forward token until AWS hands back the token it was given, an empty page in between included", async () => {
    const pages = [
      page([{ t: 1, m: LINE, i: 10 }], "f/1"),
      page([], "f/2"),
      page([{ t: 3, m: "second", i: 9 }], "f/3"),
      page([], "f/3"),
    ];
    const fake = new Fake((_r, n) => pages[n] as ReturnType<typeof page>);
    const events = await logsClient(serviceOptions(fake.transport)).readStream(GROUP, STREAM, {
      maxPages: 10,
      maxEvents: 100,
    });
    // AWS's order, as sent; the caller orders by ingestionTime itself.
    expect(events).toEqual([
      { timestamp: 1, message: LINE, ingestionTime: 10 },
      { timestamp: 3, message: "second", ingestionTime: 9 },
    ]);
    expect(fake.requests.map((_r, n) => fake.json(n).nextToken ?? null)).toEqual([null, "f/1", "f/2", "f/3"]);
    for (let n = 0; n < 4; n++) expect(fake.json(n).startFromHead).toBe(true);
  });

  it("refuses a stream whose tokens loop, or that passes its bounds, whole", async () => {
    const looping = ["f/1", "f/2", "f/1", "f/2"];
    const fake = new Fake((_r, n) => page([{ t: n, m: "x", i: n }], looping[n] ?? "f/9"));
    const e = await rejection(
      logsClient(serviceOptions(fake.transport)).readStream(GROUP, STREAM, { maxPages: 10, maxEvents: 100 }),
    );
    expect(e).toBeInstanceOf(PageLimitError);
    expect((e as PageLimitError).reason).toBe("loop");

    const endless = new Fake((_r, n) => page([{ t: n, m: "x", i: n }], `f/${n + 1}`));
    const pages = await rejection(
      logsClient(serviceOptions(endless.transport)).readStream(GROUP, STREAM, { maxPages: 3, maxEvents: 100 }),
    );
    expect((pages as PageLimitError).reason).toBe("too_many_pages");
    const items = await rejection(
      logsClient(serviceOptions(endless.transport)).readStream(GROUP, STREAM, { maxPages: 10, maxEvents: 2 }),
    );
    expect((items as PageLimitError).reason).toBe("too_many_items");
  });

  it("a throttle on any page fails the whole read: the pages before it are never the answer", async () => {
    const fake = new Fake((_r, n) =>
      n === 0 ? page([{ t: 1, m: LINE, i: 1 }], "f/1") : logsError("ThrottlingException"),
    );
    const e = await rejection(
      logsClient(serviceOptions(fake.transport)).readStream(GROUP, STREAM, { maxPages: 10, maxEvents: 100 }),
    );
    expect(e).toMatchObject({ kind: "throttled", code: "ThrottlingException", operation: "GetLogEvents" });
  });

  it("the SDK reads the same events from the same answer", async () => {
    const res = page([{ t: 1_790_000_000_000, m: LINE, i: 1_790_000_000_500 }], "f/1");
    const out = (await sdkSend(
      new CloudWatchLogsClient(sdkConfig(res)),
      new GetLogEventsCommand({ logGroupName: GROUP, logStreamName: STREAM }),
    )) as { events: unknown[]; nextForwardToken: string };
    const ours = await logsClient(serviceOptions(new Fake(() => res).transport)).getLogEvents(GROUP, STREAM, {}, null);
    expect(ours.events).toEqual(out.events);
    expect(ours.nextForwardToken).toBe(out.nextForwardToken);
  });

  it("refuses an event that is not one, never reads it as fewer events", async () => {
    for (const body of [
      '{"events":[{"timestamp":1,"message":2,"ingestionTime":3}],"nextForwardToken":"f"}',
      '{"events":[{"timestamp":1,"message":"m"}],"nextForwardToken":"f"}',
      '{"events":[{"timestamp":1,"message":"m","ingestionTime":3,"ingestionTime":4}],"nextForwardToken":"f"}',
      '{"events":[null],"nextForwardToken":"f"}',
      '{"nextForwardToken":"f"}',
    ]) {
      const fake = new Fake(() => answer(200, body, { "content-type": "application/x-amz-json-1.1" }));
      const e = await rejection(logsClient(serviceOptions(fake.transport)).getLogEvents(GROUP, STREAM, {}, null));
      expect(e, body).toMatchObject({ kind: "malformed", operation: "GetLogEvents" });
    }
  });
});

describe("the reads the plane check makes", () => {
  it("DescribeLogStreams reads the newest streams with their times, and pages through collectPages", async () => {
    const pages = [
      jsonAnswer({
        logStreams: [
          {
            logStreamName: STREAM,
            creationTime: 1,
            firstEventTimestamp: 2,
            lastEventTimestamp: 3,
            lastIngestionTime: 4,
          },
        ],
        nextToken: "n1",
      }),
      jsonAnswer({ logStreams: [{ logStreamName: "wardensec/log/01JA6K1W9S3Q5T7V9X1Z3B5D7G", creationTime: 5 }] }),
    ];
    const fake = new Fake((_r, n) => pages[n] as ReturnType<typeof jsonAnswer>);
    const logs = logsClient(serviceOptions(fake.transport));
    const streams = await collectPages(
      (t) => logs.describeLogStreams(GROUP, { orderBy: "LastEventTime", descending: true }, t),
      {
        maxPages: 5,
        maxItems: 100,
      },
    );
    expect(streams.map((s) => s.logStreamName)).toEqual([STREAM, "wardensec/log/01JA6K1W9S3Q5T7V9X1Z3B5D7G"]);
    expect(streams[0]).toMatchObject({ creationTime: 1, lastIngestionTime: 4, arn: null });
    expect(fake.json(1).nextToken).toBe("n1");
  });

  it("DescribeSubscriptionFilters reads the copy filter's empty pattern and its destination, as the SDK does", async () => {
    const res = jsonAnswer({
      subscriptionFilters: [
        {
          filterName: "wardensec-ledger-to-witness",
          logGroupName: GROUP,
          filterPattern: "",
          destinationArn: "arn:aws:logs:eu-west-1:111122223333:destination:wardensec-witness-ledger",
          distribution: "ByLogStream",
          creationTime: 1_790_000_000_000,
        },
      ],
    });
    const page = await logsClient(serviceOptions(new Fake(() => res).transport)).describeSubscriptionFilters(
      GROUP,
      null,
    );
    const out = (await sdkSend(
      new CloudWatchLogsClient(sdkConfig(res)),
      new DescribeSubscriptionFiltersCommand({ logGroupName: GROUP }),
    )) as { subscriptionFilters: Record<string, unknown>[] };
    expect(page.next).toBeNull();
    expect(page.items[0]).toMatchObject(out.subscriptionFilters[0] as Record<string, unknown>);
    expect(page.items[0]?.filterPattern).toBe("");
  });

  it.each([0, 0.5])("DescribeMetricFilters reads a transformation with default %s", async (defaultValue) => {
    const res = jsonAnswer({
      metricFilters: [
        {
          filterName: "wardensec-ran",
          filterPattern: '{ $.schema = "wardensec.run/2" }',
          logGroupName: GROUP,
          metricTransformations: [{ metricName: "Ran", metricNamespace: "Wardensec", metricValue: "1", defaultValue }],
        },
      ],
    });
    const page = await logsClient(serviceOptions(new Fake(() => res).transport)).describeMetricFilters(
      { logGroupName: GROUP },
      null,
    );
    expect(page.items[0]?.metricTransformations[0]).toEqual({
      metricName: "Ran",
      metricNamespace: "Wardensec",
      metricValue: "1",
      defaultValue,
      dimensions: null,
      unit: null,
    });
  });

  it("GetTransformer counts processors without reading them; a missing transformer is AWS's typed error", async () => {
    const res = jsonAnswer({
      logGroupIdentifier: GROUP,
      creationTime: 1,
      lastModifiedTime: 2,
      transformerConfig: [{ parseJSON: {} }, { deleteKeys: { withKeys: ["run_id"] } }],
    });
    const t = await logsClient(serviceOptions(new Fake(() => res).transport)).getTransformer(GROUP);
    expect(t).toEqual({ logGroupIdentifier: GROUP, processorCount: 2, creationTime: 1, lastModifiedTime: 2 });

    const none = await rejection(
      logsClient(serviceOptions(new Fake(() => logsError("ResourceNotFoundException")).transport)).getTransformer(
        GROUP,
      ),
    );
    expect(none).toMatchObject({ code: "ResourceNotFoundException" });
    expect((none as AwsError).kind).not.toBe("throttled");
  });

  it("GetDataProtectionPolicy returns the document, or null when the group has none", async () => {
    const doc = '{"Name":"p","Version":"2021-06-01","Statement":[]}';
    const some = await logsClient(
      serviceOptions(
        new Fake(() => jsonAnswer({ logGroupIdentifier: GROUP, policyDocument: doc, lastUpdatedTime: 7 })).transport,
      ),
    ).getDataProtectionPolicy(GROUP);
    expect(some).toEqual({ logGroupIdentifier: GROUP, policyDocument: doc, lastUpdatedTime: 7 });
    const none = await logsClient(
      serviceOptions(new Fake(() => jsonAnswer({ logGroupIdentifier: GROUP })).transport),
    ).getDataProtectionPolicy(GROUP);
    expect(none.policyDocument).toBeNull();
  });

  it("DescribeAccountPolicies reads each policy's type, scope and document", async () => {
    const res = jsonAnswer({
      accountPolicies: [
        {
          policyName: "p",
          policyType: "SUBSCRIPTION_FILTER_POLICY",
          policyDocument: '{"DestinationArn":"arn:aws:logs:eu-west-1:111122223333:destination:x"}',
          scope: "ALL",
          selectionCriteria: 'LogGroupName NOT IN ["/a"]',
          accountId: "123456789012",
          lastUpdatedTime: 3,
        },
      ],
    });
    const page = await logsClient(serviceOptions(new Fake(() => res).transport)).describeAccountPolicies(
      "SUBSCRIPTION_FILTER_POLICY",
      null,
    );
    expect(page.items[0]).toMatchObject({
      policyType: "SUBSCRIPTION_FILTER_POLICY",
      scope: "ALL",
      accountId: "123456789012",
    });
  });

  it("FilterLogEvents reads each event's stream and id", async () => {
    const res = jsonAnswer({
      events: [{ logStreamName: STREAM, timestamp: 1, message: LINE, ingestionTime: 2, eventId: "3958" }],
      searchedLogStreams: [{ logStreamName: STREAM, searchedCompletely: true }],
    });
    const page = await logsClient(serviceOptions(new Fake(() => res).transport)).filterLogEvents(GROUP, {}, null);
    expect(page).toEqual({
      items: [{ logStreamName: STREAM, timestamp: 1, message: LINE, ingestionTime: 2, eventId: "3958" }],
      next: null,
    });
  });
});

describe("the writes Defend makes to its own ledger stream", () => {
  it("CreateLogStream says whether it made the stream or found it there; any other error is thrown", async () => {
    const made = await logsClient(serviceOptions(new Fake(() => answer(200, "")).transport)).createLogStream(
      GROUP,
      "defend/x",
    );
    expect(made).toBe(true);
    const there = await logsClient(
      serviceOptions(new Fake(() => logsError("ResourceAlreadyExistsException")).transport),
    ).createLogStream(GROUP, "defend/x");
    expect(there).toBe(false);
    const e = await rejection(
      logsClient(serviceOptions(new Fake(() => logsError("AccessDeniedException")).transport)).createLogStream(
        GROUP,
        "defend/x",
      ),
    );
    expect(e).toMatchObject({ code: "AccessDeniedException" });
  });

  it("PutLogEvents: a batch AWS took whole is accepted; one it partly refused is never read as success", async () => {
    const events = [{ timestamp: 1_790_000_000_000, message: LINE }];
    const ok = await logsClient(serviceOptions(new Fake(() => jsonAnswer({})).transport)).putLogEvents(
      GROUP,
      "defend/x",
      events,
    );
    expect(ok).toEqual({ accepted: true });
    const withToken = await logsClient(
      serviceOptions(new Fake(() => jsonAnswer({ nextSequenceToken: "4958" })).transport),
    ).putLogEvents(GROUP, "defend/x", events);
    expect(withToken).toEqual({ accepted: true });

    const partly = await logsClient(
      serviceOptions(new Fake(() => jsonAnswer({ rejectedLogEventsInfo: { tooOldLogEventEndIndex: 0 } })).transport),
    ).putLogEvents(GROUP, "defend/x", events);
    expect(partly).toEqual({
      accepted: false,
      rejected: { tooNewLogEventStartIndex: null, tooOldLogEventEndIndex: 0, expiredLogEventEndIndex: null },
    });
    const entity = await logsClient(
      serviceOptions(new Fake(() => jsonAnswer({ rejectedEntityInfo: { errorType: "InvalidEntity" } })).transport),
    ).putLogEvents(GROUP, "defend/x", events);
    expect(entity.accepted).toBe(false);
  });

  it("refuses a batch AWS would refuse, before any request", async () => {
    const fake = new Fake(() => jsonAnswer({}));
    const logs = logsClient(serviceOptions(fake.transport));
    const day = 24 * 3600 * 1000;
    for (const events of [
      [],
      [
        { timestamp: 2, message: "b" },
        { timestamp: 1, message: "a" },
      ],
      [
        { timestamp: 0, message: "a" },
        { timestamp: day + 1, message: "b" },
      ],
      [{ timestamp: 1, message: "" }],
      [{ timestamp: -1, message: "a" }],
      [{ timestamp: 1, message: "\ud800" }],
      Array.from({ length: 10_001 }, () => ({ timestamp: 1, message: "a" })),
      Array.from({ length: 5 }, () => ({ timestamp: 1, message: "x".repeat(250_000) })),
    ]) {
      await expect(logs.putLogEvents(GROUP, "defend/x", events)).rejects.toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });
});

describe("input the client refuses before any request", () => {
  it("a group, stream or option AWS would not take", async () => {
    const fake = new Fake(() => jsonAnswer({ events: [] }));
    const logs = logsClient(serviceOptions(fake.transport));
    const refused = [
      () => logs.getLogEvents("ledger group", STREAM, {}, null),
      () => logs.getLogEvents(GROUP, "a:b", {}, null),
      () => logs.getLogEvents(GROUP, "a*", {}, null),
      () => logs.getLogEvents(GROUP, STREAM, { limit: 0 }, null),
      () => logs.getLogEvents(GROUP, STREAM, { startTime: 1.5 }, null),
      () => logs.getLogEvents(GROUP, STREAM, {}, ""),
      () => logs.describeLogStreams(GROUP, { orderBy: "LastEventTime", logStreamNamePrefix: "x" }, null),
      () => logs.describeLogStreams(GROUP, { limit: 51 }, null),
      () => logs.describeMetricFilters({ metricName: "Ran" }, null),
      () => logs.describeMetricFilters({ filterNamePrefix: "wd" }, null),
      () => logs.filterLogEvents(GROUP, { logStreamNames: [] }, null),
      () => logs.filterLogEvents(GROUP, { logStreamNames: [STREAM], logStreamNamePrefix: "f" }, null),
      () => logs.describeAccountPolicies("ANY" as "DATA_PROTECTION_POLICY", null),
      () => logs.getTransformer("arn:aws:s3:::bucket"),
      () => logs.readStream(GROUP, STREAM, { maxPages: 0, maxEvents: 1 }),
    ];
    for (const call of refused) await expect(call()).rejects.toBeInstanceOf(ProtocolInputError);
    expect(fake.requests).toHaveLength(0);
  });
});

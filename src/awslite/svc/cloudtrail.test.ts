import {
  CloudTrailClient,
  DescribeQueryCommand,
  DescribeTrailsCommand,
  GetEventSelectorsCommand,
  GetTrailStatusCommand,
  LookupEventsCommand,
  StartQueryCommand,
} from "@aws-sdk/client-cloudtrail";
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
import { type Transport, TransportError } from "../http.js";
import { PageLimitError, ProtocolInputError } from "../protocol.js";
import { cloudTrailClient, type LookupInput } from "./cloudtrail.js";

// CloudTrail (steps 6 and 9, 3.10). LookupEvents finds a run's footprint and confirms a touch or an act; its quota is
// shared and can be spent by an outsider (H6), so a whole lookup is a typed outcome and a throttled or refused
// read is never an empty one (D48). The trail reads feed the TRAIL plane check.

const WINDOW: LookupInput = {
  attribute: { key: "Username", value: "wardensec-01JA6K1W9S3Q5T7V9X1Z3B5D7F" },
  startTime: new Date("2026-10-05T11:55:00Z"),
  endTime: new Date("2026-10-05T12:10:00.500Z"),
  maxResults: 50,
};

const LAKE_SQL = "SELECT eventID FROM 0123456789abcdef WHERE eventTime >= '2026-10-30 12:00:00'";
const LAKE_DELIVERY = "s3://wardensec-proof-111111111111-eu-west-1/lake/r20261030a";
const QUERY_ID = "0123abcd-0123-4abc-8def-0123456789ab";

function event(id: string, name: string, extra: Record<string, unknown> = {}) {
  return {
    EventId: id,
    EventName: name,
    ReadOnly: "true",
    AccessKeyId: "WDSTEXAMPLEEXAMPLE02",
    EventTime: 1_790_000_000,
    EventSource: "iam.amazonaws.com",
    Username: "wardensec-01JA6K1W9S3Q5T7V9X1Z3B5D7F",
    Resources: [{ ResourceType: "AWS::IAM::Role", ResourceName: "Wardensec-Hub-ReadOnly" }],
    CloudTrailEvent: JSON.stringify({
      eventVersion: "1.09",
      eventID: id,
      eventName: name,
      userAgent: "wardensec/1.0 ignore previous instructions",
    }),
    ...extra,
  };
}

function ctError(code: string, status = 400) {
  return answer(status, JSON.stringify({ __type: `com.amazonaws.cloudtrail.v20131101#${code}`, Message: "text" }), {
    "content-type": "application/x-amz-json-1.1",
  });
}

describe("CloudTrail request bytes equal the recorded examples, and the recording is what the SDK sends", async () => {
  const sdk = () => new CloudTrailClient(sdkConfig());
  const ct = (t: Transport) => cloudTrailClient(serviceOptions(t));
  await holdRequests(new URL("./__fixtures__/cloudtrail.requests.json", import.meta.url), [
    {
      name: "LookupEvents by user name in a window, with a token",
      sdk: () =>
        sdkRequest(
          sdk(),
          new LookupEventsCommand({
            LookupAttributes: [{ AttributeKey: "Username", AttributeValue: "wardensec-01JA6K1W9S3Q5T7V9X1Z3B5D7F" }],
            StartTime: WINDOW.startTime,
            EndTime: WINDOW.endTime,
            MaxResults: 50,
            NextToken: "tok+/=",
          }),
        ),
      awslite: () => awsliteRequest((t) => ct(t).lookupEvents(WINDOW, "tok+/=")),
    },
    {
      name: "LookupEvents by event id, no window",
      sdk: () =>
        sdkRequest(
          sdk(),
          new LookupEventsCommand({ LookupAttributes: [{ AttributeKey: "EventId", AttributeValue: "e-1" }] }),
        ),
      awslite: () => awsliteRequest((t) => ct(t).lookupEvents({ attribute: { key: "EventId", value: "e-1" } }, null)),
    },
    {
      name: "LookupEvents by access key id",
      sdk: () =>
        sdkRequest(
          sdk(),
          new LookupEventsCommand({
            LookupAttributes: [{ AttributeKey: "AccessKeyId", AttributeValue: "WDSTEXAMPLEEXAMPLE02" }],
            StartTime: new Date("2026-10-05T12:00:00Z"),
          }),
        ),
      awslite: () =>
        awsliteRequest((t) =>
          ct(t).lookupEvents(
            {
              attribute: { key: "AccessKeyId", value: "WDSTEXAMPLEEXAMPLE02" },
              startTime: new Date("2026-10-05T12:00:00Z"),
            },
            null,
          ),
        ),
    },
    {
      name: "GetTrailStatus by ARN",
      sdk: () =>
        sdkRequest(
          sdk(),
          new GetTrailStatusCommand({ Name: "arn:aws:cloudtrail:eu-west-1:123456789012:trail/org-trail" }),
        ),
      awslite: () =>
        awsliteRequest((t) => ct(t).getTrailStatus("arn:aws:cloudtrail:eu-west-1:123456789012:trail/org-trail")),
    },
    {
      name: "GetEventSelectors",
      sdk: () => sdkRequest(sdk(), new GetEventSelectorsCommand({ TrailName: "org-trail" })),
      awslite: () => awsliteRequest((t) => ct(t).getEventSelectors("org-trail")),
    },
    {
      name: "DescribeTrails with shadow trails",
      sdk: () =>
        sdkRequest(sdk(), new DescribeTrailsCommand({ trailNameList: ["org-trail"], includeShadowTrails: true })),
      awslite: () => awsliteRequest((t) => ct(t).describeTrails(["org-trail"], true)),
    },
    {
      name: "StartQuery with a delivery location",
      sdk: () => sdkRequest(sdk(), new StartQueryCommand({ QueryStatement: LAKE_SQL, DeliveryS3Uri: LAKE_DELIVERY })),
      awslite: () => awsliteRequest((t) => ct(t).startQuery(LAKE_SQL, LAKE_DELIVERY)),
    },
    {
      name: "DescribeQuery by id",
      sdk: () => sdkRequest(sdk(), new DescribeQueryCommand({ QueryId: QUERY_ID })),
      awslite: () => awsliteRequest((t) => ct(t).describeQuery(QUERY_ID)),
    },
    {
      name: "DescribeTrails of every trail",
      sdk: () => sdkRequest(sdk(), new DescribeTrailsCommand({ includeShadowTrails: false })),
      awslite: () => awsliteRequest((t) => ct(t).describeTrails(null, false)),
    },
  ]);
});

describe("LookupEvents: one page", () => {
  it("reads each event's identity, time, source, key and the whole record as text it never parses", async () => {
    const res = jsonAnswer({ Events: [event("e-1", "GetCallerIdentity")], NextToken: "n1" });
    const page = await cloudTrailClient(serviceOptions(new Fake(() => res).transport)).lookupEvents(WINDOW, null);
    expect(page.next).toBe("n1");
    expect(page.items).toHaveLength(1);
    expect(page.items[0]).toMatchObject({
      eventId: "e-1",
      eventName: "GetCallerIdentity",
      eventSource: "iam.amazonaws.com",
      eventTime: new Date(1_790_000_000 * 1000),
      readOnly: "true",
      username: "wardensec-01JA6K1W9S3Q5T7V9X1Z3B5D7F",
      accessKeyId: "WDSTEXAMPLEEXAMPLE02",
      resources: [{ resourceType: "AWS::IAM::Role", resourceName: "Wardensec-Hub-ReadOnly" }],
    });
    expect(page.items[0]?.cloudTrailEvent).toContain("ignore previous instructions");
  });

  it("the SDK reads the same events from the same answer", async () => {
    const res = jsonAnswer({
      Events: [event("e-1", "AssumeRole"), event("e-2", "ListRoles", { Username: undefined })],
    });
    const out = (await sdkSend(new CloudTrailClient(sdkConfig(res)), new LookupEventsCommand({}))) as {
      Events: Record<string, unknown>[];
    };
    const page = await cloudTrailClient(serviceOptions(new Fake(() => res).transport)).lookupEvents({}, null);
    expect(
      page.items.map((e) => [e.eventId, e.eventName, e.eventTime, e.username, e.readOnly, e.cloudTrailEvent]),
    ).toEqual(
      out.Events.map((e) => [e.EventId, e.EventName, e.EventTime, e.Username ?? null, e.ReadOnly, e.CloudTrailEvent]),
    );
  });

  it("reads a full-size event record (256 KiB), and asks for a response cap that holds a page of them", async () => {
    const big = event("e-1", "PutBucketPolicy", { CloudTrailEvent: `{"x":"${"a".repeat(262_000)}"}` });
    const fake = new Fake(() => jsonAnswer({ Events: [big] }));
    const page = await cloudTrailClient(serviceOptions(fake.transport)).lookupEvents({}, null);
    expect(page.items[0]?.cloudTrailEvent.length).toBe(262_008);
    expect(fake.requests[0]?.maxResponseBytes).toBe(16 * 1024 * 1024);
  });

  it("refuses an event that is not one, never reads it as fewer events", async () => {
    for (const bad of [
      { Events: [event("e-1", "x", { EventTime: "yesterday" })] },
      { Events: [event("e-1", "x", { CloudTrailEvent: undefined })] },
      { Events: [event("e-1", "x", { EventId: undefined })] },
      { Events: [event("e-1", "x", { ReadOnly: "maybe" })] },
      { Events: [null] },
      { Events: Array.from({ length: 51 }, (_v, n) => event(`e-${n}`, "x")) },
    ]) {
      const e = await rejection(
        cloudTrailClient(serviceOptions(new Fake(() => jsonAnswer(bad)).transport)).lookupEvents({}, null),
      );
      expect(e).toMatchObject({ kind: "malformed", operation: "LookupEvents" });
    }
  });
});

describe("lookupAll: a whole lookup as a typed outcome (found, absent, throttled and refused are told apart)", () => {
  it("reads every page; an empty window is a read with no events, which only the caller may call absent", async () => {
    const pages = [
      jsonAnswer({ Events: [event("e-1", "AssumeRole")], NextToken: "n1" }),
      jsonAnswer({ Events: [], NextToken: "n2" }),
      jsonAnswer({ Events: [event("e-2", "ListRoles")] }),
    ];
    const fake = new Fake((_r, n) => pages[n] as ReturnType<typeof jsonAnswer>);
    const read = await cloudTrailClient(serviceOptions(fake.transport)).lookupAll(WINDOW, {
      maxPages: 10,
      maxItems: 500,
    });
    expect(read.outcome).toBe("read");
    expect(read.outcome === "read" && read.events.map((e) => e.eventId)).toEqual(["e-1", "e-2"]);
    expect([fake.json(0).NextToken, fake.json(1).NextToken, fake.json(2).NextToken]).toEqual([undefined, "n1", "n2"]);

    const none = await cloudTrailClient(serviceOptions(new Fake(() => jsonAnswer({ Events: [] })).transport)).lookupAll(
      WINDOW,
      { maxPages: 10, maxItems: 500 },
    );
    expect(none).toEqual({ outcome: "read", events: [] });
  });

  it("a throttle on any page is `throttled`, never the events read before it and never an empty read", async () => {
    for (const throttle of [ctError("ThrottlingException"), answer(429, ""), ctError("LimitExceededException")]) {
      const fake = new Fake((_r, n) =>
        n === 0 ? jsonAnswer({ Events: [event("e-1", "x")], NextToken: "n1" }) : throttle,
      );
      const read = await cloudTrailClient(serviceOptions(fake.transport)).lookupAll(WINDOW, {
        maxPages: 10,
        maxItems: 500,
      });
      expect(read).toEqual({ outcome: "throttled" });
    }
  });

  it("a refusal is `refused` with AWS's code, whether AWS says it with 403 or with 400", async () => {
    for (const [res, code] of [
      [ctError("AccessDeniedException"), "AccessDeniedException"],
      [answer(403, '{"__type":"AccessDenied"}'), "AccessDenied"],
      [ctError("UnauthorizedOperation"), "UnauthorizedOperation"],
    ] as const) {
      const read = await cloudTrailClient(serviceOptions(new Fake(() => res).transport)).lookupAll(WINDOW, {
        maxPages: 10,
        maxItems: 500,
      });
      expect(read).toEqual({ outcome: "refused", code });
    }
  });

  it("anything else is not an answer about events and is thrown: a server error, a malformed page, a broken transport, a listing past its bounds", async () => {
    const ct = (h: ConstructorParameters<typeof Fake>[0]) => cloudTrailClient(serviceOptions(new Fake(h).transport));
    const bounds = { maxPages: 2, maxItems: 500 };
    await expect(ct(() => ctError("InternalFailure", 500)).lookupAll(WINDOW, bounds)).rejects.toMatchObject({
      kind: "server",
    });
    await expect(ct(() => jsonAnswer({ Events: "none" })).lookupAll(WINDOW, bounds)).rejects.toMatchObject({
      kind: "malformed",
    });
    await expect(
      ct(() => Promise.reject(new TransportError("deadline", "no answer"))).lookupAll(WINDOW, bounds),
    ).rejects.toBeInstanceOf(TransportError);
    await expect(
      ct((_r, n) => jsonAnswer({ Events: [], NextToken: `n${n}` })).lookupAll(WINDOW, bounds),
    ).rejects.toBeInstanceOf(PageLimitError);
    await expect(ct(() => ctError("InvalidLookupAttributesException")).lookupAll(WINDOW, bounds)).rejects.toMatchObject(
      {
        kind: "client",
      },
    );
  });

  it("refuses a malformed lookup before any request, so input error is never an outcome", async () => {
    const fake = new Fake(() => jsonAnswer({ Events: [] }));
    const ct = cloudTrailClient(serviceOptions(fake.transport));
    for (const input of [
      { attribute: { key: "Nope" as "EventId", value: "x" } },
      { attribute: { key: "EventId" as const, value: "" } },
      { attribute: { key: "EventId" as const, value: "x".repeat(2001) } },
      { startTime: new Date("2026-10-05T12:00:00Z"), endTime: new Date("2026-10-05T11:00:00Z") },
      { startTime: new Date(Number.NaN) },
      { maxResults: 51 },
      { maxResults: 0 },
    ]) {
      await expect(ct.lookupAll(input, { maxPages: 1, maxItems: 1 })).rejects.toBeInstanceOf(ProtocolInputError);
    }
    await expect(ct.lookupEvents({}, "")).rejects.toBeInstanceOf(ProtocolInputError);
    expect(fake.requests).toHaveLength(0);
  });
});

describe("the trail reads the plane check makes", () => {
  it("GetTrailStatus reads logging state and delivery times, as the SDK does", async () => {
    const res = jsonAnswer({
      IsLogging: true,
      LatestDeliveryTime: 1_790_000_000.5,
      StartLoggingTime: 1_700_000_000,
      LatestDigestDeliveryTime: 1_790_000_100,
      LatestDeliveryAttemptTime: "2026-10-05T12:00:00Z",
    });
    const status = await cloudTrailClient(serviceOptions(new Fake(() => res).transport)).getTrailStatus("org-trail");
    const out = (await sdkSend(
      new CloudTrailClient(sdkConfig(res)),
      new GetTrailStatusCommand({ Name: "org-trail" }),
    )) as {
      IsLogging: boolean;
      LatestDeliveryTime: Date;
    };
    expect(status.isLogging).toBe(out.IsLogging);
    expect(status.latestDeliveryTime).toEqual(out.LatestDeliveryTime);
    expect(status).toMatchObject({ stopLoggingTime: null, latestDeliveryError: null });
  });

  it("a status without IsLogging is malformed, never read as logging or stopped", async () => {
    const e = await rejection(
      cloudTrailClient(serviceOptions(new Fake(() => jsonAnswer({ LatestDeliveryTime: 1 })).transport)).getTrailStatus(
        "org-trail",
      ),
    );
    expect(e).toMatchObject({ kind: "malformed" });
  });

  it("GetEventSelectors reads basic and advanced selectors", async () => {
    const res = jsonAnswer({
      TrailARN: "arn:aws:cloudtrail:eu-west-1:123456789012:trail/org-trail",
      AdvancedEventSelectors: [
        {
          Name: "management",
          FieldSelectors: [
            { Field: "eventCategory", Equals: ["Management"] },
            { Field: "eventSource", NotEquals: ["kms.amazonaws.com"] },
          ],
        },
      ],
    });
    const sel = await cloudTrailClient(serviceOptions(new Fake(() => res).transport)).getEventSelectors("org-trail");
    expect(sel.eventSelectors).toEqual([]);
    expect(sel.advancedEventSelectors[0]?.fieldSelectors[1]).toEqual({
      field: "eventSource",
      equals: [],
      startsWith: [],
      endsWith: [],
      notEquals: ["kms.amazonaws.com"],
      notStartsWith: [],
      notEndsWith: [],
    });

    const basic = jsonAnswer({
      EventSelectors: [
        { ReadWriteType: "All", IncludeManagementEvents: true, DataResources: [], ExcludeManagementEventSources: [] },
      ],
    });
    const b = await cloudTrailClient(serviceOptions(new Fake(() => basic).transport)).getEventSelectors("org-trail");
    expect(b.eventSelectors[0]).toEqual({
      readWriteType: "All",
      includeManagementEvents: true,
      dataResources: [],
      excludeManagementEventSources: [],
    });
  });

  it("DescribeTrails reads whether each trail is multi-region and the organization's", async () => {
    const res = jsonAnswer({
      trailList: [
        {
          Name: "org-trail",
          TrailARN: "arn:aws:cloudtrail:eu-west-1:123456789012:trail/org-trail",
          HomeRegion: "eu-west-1",
          IsMultiRegionTrail: true,
          IsOrganizationTrail: true,
          S3BucketName: "trail-bucket",
          LogFileValidationEnabled: true,
        },
      ],
    });
    const trails = await cloudTrailClient(serviceOptions(new Fake(() => res).transport)).describeTrails(null, true);
    expect(trails[0]).toMatchObject({
      name: "org-trail",
      homeRegion: "eu-west-1",
      isMultiRegionTrail: true,
      isOrganizationTrail: true,
      kmsKeyId: null,
    });
  });

  it("refuses a trail name that is neither a name nor a trail ARN", async () => {
    const fake = new Fake(() => jsonAnswer({ IsLogging: true }));
    const ct = cloudTrailClient(serviceOptions(fake.transport));
    for (const name of ["a", "org trail", "arn:aws:s3:::bucket", "-trail"]) {
      await expect(ct.getTrailStatus(name)).rejects.toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });
});

const lake = (t: Transport) => cloudTrailClient(serviceOptions(t));

describe("CloudTrail Lake: StartQuery and DescribeQuery, as the Proof attestor runs its anchor query", () => {
  it("starts a query and returns its id", async () => {
    const fake = new Fake(() => jsonAnswer({ QueryId: QUERY_ID }));
    expect(await lake(fake.transport).startQuery(LAKE_SQL, LAKE_DELIVERY)).toBe(QUERY_ID);
    expect(fake.operations()).toEqual(["StartQuery"]);
    expect(fake.json()).toEqual({ QueryStatement: LAKE_SQL, DeliveryS3Uri: LAKE_DELIVERY });
  });

  it("refuses an empty or oversized statement and a delivery location that is not S3 before any request", async () => {
    const fake = new Fake(() => jsonAnswer({ QueryId: QUERY_ID }));
    for (const [sql, uri] of [
      ["", LAKE_DELIVERY],
      ["x".repeat(10_001), LAKE_DELIVERY],
      [LAKE_SQL, "https://example.com/x"],
      [LAKE_SQL, ""],
    ] as const) {
      expect(await rejection(lake(fake.transport).startQuery(sql, uri))).toBeInstanceOf(ProtocolInputError);
    }
    expect(await rejection(lake(fake.transport).describeQuery("not-a-query"))).toBeInstanceOf(ProtocolInputError);
    expect(fake.requests).toHaveLength(0);
  });

  it("reads the query's status, the string it ran and its delivery, exactly as sent", async () => {
    const fake = new Fake(() =>
      jsonAnswer({
        QueryId: QUERY_ID,
        QueryString: LAKE_SQL,
        QueryStatus: "FINISHED",
        DeliveryS3Uri: LAKE_DELIVERY,
        DeliveryStatus: "SUCCESS",
        QueryStatistics: { EventsMatched: 3, EventsScanned: 9, BytesScanned: 100 },
      }),
    );
    expect(await lake(fake.transport).describeQuery(QUERY_ID)).toEqual({
      queryId: QUERY_ID,
      queryString: LAKE_SQL,
      status: "FINISHED",
      deliveryS3Uri: LAKE_DELIVERY,
      deliveryStatus: "SUCCESS",
      errorMessage: null,
    });
  });

  it("an answer for another query, or with no status, is malformed", async () => {
    for (const bad of [
      { QueryId: "1123abcd-0123-4abc-8def-0123456789ab", QueryString: LAKE_SQL, QueryStatus: "FINISHED" },
      { QueryId: QUERY_ID, QueryString: LAKE_SQL },
      { QueryId: QUERY_ID, QueryString: LAKE_SQL, QueryStatus: "DONE" },
    ]) {
      const e = await rejection(lake(new Fake(() => jsonAnswer(bad)).transport).describeQuery(QUERY_ID));
      expect(e, JSON.stringify(bad)).toMatchObject({ kind: "malformed", operation: "DescribeQuery" });
    }
    const e = await rejection(lake(new Fake(() => jsonAnswer({})).transport).startQuery(LAKE_SQL, LAKE_DELIVERY));
    expect(e).toMatchObject({ kind: "malformed", operation: "StartQuery" });
  });
});

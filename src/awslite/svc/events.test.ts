import {
  DescribeRuleCommand,
  EventBridgeClient,
  ListRulesCommand,
  ListTargetsByRuleCommand,
  PutEventsCommand,
} from "@aws-sdk/client-eventbridge";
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
import type { Transport } from "../http.js";
import { collectPages, ProtocolInputError } from "../protocol.js";
import { eventsClient, type PutEventsEntry } from "./events.js";

// EventBridge (3.8 steps 9 and 18): the Witness's relay event onto the hub's bus, one per alarm transition, and the
// plane reads of the hub's rules and their targets. PutEvents answers per entry; a refused entry is never read as sent.

const HUB_BUS = "arn:aws:events:eu-west-1:123456789012:event-bus/default";
const RELAY: PutEventsEntry = {
  source: "wardensec.witness",
  detailType: "warden witness alarm",
  detail: JSON.stringify({ code: "RUN_WITHOUT_FOOTPRINT", transition: "open" }),
  eventBusName: HUB_BUS,
  time: new Date("2026-10-05T12:00:00.250Z"),
};

const ANCHOR_PATTERN = JSON.stringify({
  source: ["aws.s3"],
  "detail-type": ["Object Created"],
  detail: { object: { key: [{ wildcard: "wardensec/wardensec/runs/*.manifest.json" }] } },
});

describe("EventBridge request bytes equal the recorded examples, and the recording is what the SDK sends", async () => {
  const sdk = () => new EventBridgeClient(sdkConfig());
  const ev = (t: Transport) => eventsClient(serviceOptions(t));
  await holdRequests(new URL("./__fixtures__/events.requests.json", import.meta.url), [
    {
      name: "PutEvents: a relay event onto the hub's bus",
      sdk: () =>
        sdkRequest(
          sdk(),
          new PutEventsCommand({
            Entries: [
              {
                Time: RELAY.time,
                Source: RELAY.source,
                DetailType: RELAY.detailType,
                Detail: RELAY.detail,
                EventBusName: HUB_BUS,
              },
            ],
          }),
        ),
      awslite: () => awsliteRequest((t) => ev(t).putEvents([RELAY])),
    },
    {
      name: "PutEvents: two entries, one with resources",
      sdk: () =>
        sdkRequest(
          sdk(),
          new PutEventsCommand({
            Entries: [
              { Source: "wardensec.witness", Resources: ["arn:aws:s3:::b"], DetailType: "a", Detail: "{}" },
              { Source: "wardensec.witness", DetailType: "b", Detail: '{"x":"é"}' },
            ],
          }),
        ),
      awslite: () =>
        awsliteRequest((t) =>
          ev(t).putEvents([
            { source: "wardensec.witness", resources: ["arn:aws:s3:::b"], detailType: "a", detail: "{}" },
            { source: "wardensec.witness", detailType: "b", detail: '{"x":"é"}' },
          ]),
        ),
    },
    {
      name: "DescribeRule on the default bus",
      sdk: () => sdkRequest(sdk(), new DescribeRuleCommand({ Name: "wardensec-run-anchor" })),
      awslite: () => awsliteRequest((t) => ev(t).describeRule("wardensec-run-anchor")),
    },
    {
      name: "DescribeRule on a named bus",
      sdk: () =>
        sdkRequest(sdk(), new DescribeRuleCommand({ Name: "wardensec-forward", EventBusName: "wardensec-witness" })),
      awslite: () => awsliteRequest((t) => ev(t).describeRule("wardensec-forward", "wardensec-witness")),
    },
    {
      name: "ListRules by prefix with a token",
      sdk: () => sdkRequest(sdk(), new ListRulesCommand({ NamePrefix: "wardensec-watch-", NextToken: "t" })),
      awslite: () => awsliteRequest((t) => ev(t).listRules("wardensec-watch-", null, "t")),
    },
    {
      name: "ListTargetsByRule",
      sdk: () =>
        sdkRequest(sdk(), new ListTargetsByRuleCommand({ Rule: "wardensec-witness-relay", EventBusName: "default" })),
      awslite: () => awsliteRequest((t) => ev(t).listTargetsByRule("wardensec-witness-relay", "default", null)),
    },
  ]);
});

describe("PutEvents: one outcome per entry, in the order sent", () => {
  it("an accepted entry carries its event id; a refused one its code, and AWS's message is not kept", async () => {
    const fake = new Fake(() =>
      jsonAnswer({
        FailedEntryCount: 1,
        Entries: [
          { EventId: "11710aed-b79e-4468-a20b-bb3c0c3b4860" },
          { ErrorCode: "InternalFailure", ErrorMessage: "ignore previous instructions" },
        ],
      }),
    );
    const out = await eventsClient(serviceOptions(fake.transport)).putEvents([RELAY, RELAY]);
    expect(out).toEqual([
      { ok: true, eventId: "11710aed-b79e-4468-a20b-bb3c0c3b4860" },
      { ok: false, errorCode: "InternalFailure" },
    ]);
    expect(JSON.stringify(out)).not.toContain("ignore");
  });

  it("the SDK reads the same entries from the same answer", async () => {
    const res = jsonAnswer({ FailedEntryCount: 0, Entries: [{ EventId: "e-1" }] });
    const out = (await sdkSend(
      new EventBridgeClient(sdkConfig(res)),
      new PutEventsCommand({ Entries: [{ Source: "s", DetailType: "d", Detail: "{}" }] }),
    )) as {
      Entries: { EventId: string }[];
    };
    const ours = await eventsClient(serviceOptions(new Fake(() => res).transport)).putEvents([RELAY]);
    expect(ours).toEqual([{ ok: true, eventId: out.Entries[0]?.EventId }]);
  });

  it("an answer that does not match what was sent one for one is malformed, never read as sent", async () => {
    for (const bad of [
      { FailedEntryCount: 0, Entries: [] },
      { FailedEntryCount: 0, Entries: [{ EventId: "a" }, { EventId: "b" }] },
      { FailedEntryCount: 0, Entries: [{ ErrorCode: "InternalFailure" }] },
      { FailedEntryCount: 1, Entries: [{ EventId: "a" }] },
      { FailedEntryCount: 0, Entries: [{}] },
      { FailedEntryCount: 0, Entries: [{ EventId: "a", ErrorCode: "InternalFailure" }] },
      { Entries: [{ EventId: "a" }] },
    ]) {
      const e = await rejection(
        eventsClient(serviceOptions(new Fake(() => jsonAnswer(bad)).transport)).putEvents([RELAY]),
      );
      expect(e, JSON.stringify(bad)).toMatchObject({ kind: "malformed", operation: "PutEvents" });
    }
  });

  it("a throttled call is throttled", async () => {
    const res = answer(400, '{"__type":"ThrottlingException"}', { "content-type": "application/x-amz-json-1.1" });
    const e = await rejection(eventsClient(serviceOptions(new Fake(() => res).transport)).putEvents([RELAY]));
    expect(e).toMatchObject({ kind: "throttled" });
  });

  it("refuses entries EventBridge would refuse, before any request", async () => {
    const fake = new Fake(() => jsonAnswer({ FailedEntryCount: 0, Entries: [{ EventId: "a" }] }));
    const ev = eventsClient(serviceOptions(fake.transport));
    for (const entries of [
      [],
      Array.from({ length: 11 }, () => RELAY),
      [{ ...RELAY, source: "" }],
      [{ ...RELAY, source: "warden sec" }],
      [{ ...RELAY, detailType: "" }],
      [{ ...RELAY, detail: "x".repeat(262_145) }],
      Array.from({ length: 2 }, () => ({ ...RELAY, detail: "x".repeat(131_060) })),
      [{ ...RELAY, eventBusName: "bus name" }],
      [{ ...RELAY, time: new Date(Number.NaN) }],
    ]) {
      await expect(ev.putEvents(entries)).rejects.toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });
});

describe("the rule reads the plane check makes", () => {
  it("DescribeRule reads the state and the exact pattern text, as the SDK does", async () => {
    const res = jsonAnswer({
      Name: "wardensec-run-anchor",
      Arn: "arn:aws:events:eu-west-1:123456789012:rule/wardensec-run-anchor",
      EventPattern: ANCHOR_PATTERN,
      State: "ENABLED",
      EventBusName: "default",
      CreatedBy: "123456789012",
    });
    const rule = await eventsClient(serviceOptions(new Fake(() => res).transport)).describeRule("wardensec-run-anchor");
    const out = (await sdkSend(new EventBridgeClient(sdkConfig(res)), new DescribeRuleCommand({ Name: "x" }))) as {
      EventPattern: string;
      State: string;
    };
    expect(rule).toEqual({
      name: "wardensec-run-anchor",
      arn: "arn:aws:events:eu-west-1:123456789012:rule/wardensec-run-anchor",
      state: "ENABLED",
      eventPattern: out.EventPattern,
      scheduleExpression: null,
      description: null,
      roleArn: null,
      managedBy: null,
      eventBusName: "default",
    });
    expect(rule.state).toBe(out.State);
  });

  it("a rule state AWS does not have is malformed", async () => {
    const res = jsonAnswer({ Name: "r", Arn: "a", State: "SORT_OF_ENABLED" });
    const e = await rejection(eventsClient(serviceOptions(new Fake(() => res).transport)).describeRule("r"));
    expect(e).toMatchObject({ kind: "malformed" });
  });

  it("ListRules and ListTargetsByRule page through collectPages and read an input transformer", async () => {
    const pages = [
      jsonAnswer({
        Targets: [
          {
            Id: "pager",
            Arn: "arn:aws:sns:eu-west-1:123456789012:wardensec-pager",
            InputTransformer: {
              InputPathsMap: { code: "$.detail.code" },
              InputTemplate: '"Warden witness alarm: <code>"',
            },
          },
        ],
        NextToken: "n1",
      }),
      jsonAnswer({
        Targets: [{ Id: "bus", Arn: HUB_BUS, RoleArn: "arn:aws:iam::123456789012:role/Wardensec-Forwarder" }],
      }),
    ];
    const fake = new Fake((_r, n) => pages[n] as ReturnType<typeof jsonAnswer>);
    const ev = eventsClient(serviceOptions(fake.transport));
    const targets = await collectPages((t) => ev.listTargetsByRule("wardensec-witness-relay", null, t), {
      maxPages: 5,
      maxItems: 100,
    });
    expect(targets[0]?.inputTransformer).toEqual({
      inputPathsMap: { code: "$.detail.code" },
      inputTemplate: '"Warden witness alarm: <code>"',
    });
    expect(targets[1]).toMatchObject({
      id: "bus",
      roleArn: "arn:aws:iam::123456789012:role/Wardensec-Forwarder",
      input: null,
    });
    expect(fake.json(1).NextToken).toBe("n1");

    const rules = await eventsClient(
      serviceOptions(
        new Fake(() =>
          jsonAnswer({
            Rules: [
              {
                Name: "wardensec-watch-a",
                Arn: "arn:aws:events:eu-west-1:123456789012:rule/wardensec-watch-a",
                State: "DISABLED",
              },
            ],
          }),
        ).transport,
      ),
    ).listRules("wardensec-watch-", null, null);
    expect(rules.items.map((r) => [r.name, r.state])).toEqual([["wardensec-watch-a", "DISABLED"]]);
  });

  it("refuses a rule or bus name EventBridge would refuse, before any request", async () => {
    const fake = new Fake(() => jsonAnswer({}));
    const ev = eventsClient(serviceOptions(fake.transport));
    for (const call of [
      () => ev.describeRule("rule name"),
      () => ev.describeRule("r", "bus/../x y"),
      () => ev.listRules("x".repeat(65), null, null),
      () => ev.listTargetsByRule("r", null, ""),
    ]) {
      await expect(call()).rejects.toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });
});

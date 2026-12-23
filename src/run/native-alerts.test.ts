import { readFileSync } from "node:fs";
import {
  CloudWatchClient,
  DescribeAlarmHistoryCommand,
  DescribeAlarmsCommand,
  GetMetricDataCommand,
} from "@aws-sdk/client-cloudwatch";
import { ListSubscriptionsByTopicCommand, PublishCommand, SNSClient } from "@aws-sdk/client-sns";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, expect, it, vi } from "vitest";
import { type CfnObject, parseTemplate } from "../../tools/cfn.js";
import {
  AlertHistory,
  alertPublicationReport,
  alertPublishes,
  noticeAlarms,
  recordNotice,
  sampleAlerts,
} from "../notify/alert-publishes.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { collectAlerts, pagerWatchers } from "./native-alerts.js";
import { installAlarmPath } from "./self.js";

const region = "us-east-1";
const topic = "arn:aws:sns:us-east-1:111122223333:wardensec-notice";
const now = Date.parse("2026-12-09T04:05:00Z");
const watcher = "wardensec-notice-new";
const sns = new SNSClient({ region });
const cloud = new CloudWatchClient({ region });
const sm = mockClient(sns);
const cm = mockClient(cloud);
afterEach(() => {
  sm.reset();
  cm.reset();
});
const alarms = noticeAlarms.map((AlarmName) => ({
  AlarmName,
  StateValue: AlarmName === watcher ? ("OK" as const) : ("ALARM" as const),
  ActionsEnabled: true,
  AlarmActions: [topic],
  OKActions: [topic],
}));
function fixture() {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const sample = (ms: number, options: Partial<Parameters<typeof collectAlerts>[0]> = {}) =>
    collectAlerts({
      store,
      bucket: BUCKET,
      now: now + ms,
      gate: { packs: [], canaries: [] },
      signal: AbortSignal.timeout(30000),
      cloud: () => cloud,
      sns: () => sns,
      topic,
      region,
      pause: async () => undefined,
      ...options,
    });
  const subscribe = (confirmed: boolean) =>
    sm.on(ListSubscriptionsByTopicCommand).resolves({
      Subscriptions: [
        {
          Protocol: "email",
          TopicArn: topic,
          SubscriptionArn: confirmed ? `${topic}:11111111-1111-4111-8111-111111111111` : "PendingConfirmation",
          Endpoint: "operator@example.test",
        },
      ],
    });
  subscribe(false);
  sm.on(PublishCommand).resolves({ MessageId: "summary-id" });
  cm.on(DescribeAlarmsCommand).resolves({ MetricAlarms: alarms });
  const action = (state: string) => ({
    AlarmName: watcher,
    Timestamp: new Date(now - (state === "Failed" ? 3000 : 1000)),
    HistoryItemType: "Action" as const,
    HistoryData: JSON.stringify({
      actionState: state,
      notificationResource: topic,
      publishedMessage: JSON.stringify({
        default: JSON.stringify({ AlarmName: watcher, NewStateValue: "OK", NewStateReason: "private reason" }),
      }),
    }),
  });
  cm.on(DescribeAlarmHistoryCommand).resolves({ AlarmHistoryItems: [] });
  cm.on(DescribeAlarmHistoryCommand, { AlarmName: watcher })
    .resolvesOnce({ AlarmHistoryItems: [action("Failed")], NextToken: "second" })
    .resolves({ AlarmHistoryItems: [action("Succeeded")] });
  const series = pagerWatchers(BUCKET, region).map((_, i) => ({
    Id: `w${i}`,
    StatusCode: "Complete" as const,
    Timestamps: [new Date(now - 60000), new Date(now - 120000)],
    Values: i === 0 ? [5, 4] : [i === 1 ? 3 : 0, 0],
  }));
  cm.on(GetMetricDataCommand).resolves({ MetricDataResults: series });
  return { sample, store, subscribe, series, bucket, action };
}
it("counts a paged watcher series once across partial and complete pages", async () => {
  const { store, sample, series } = fixture();
  cm.on(GetMetricDataCommand)
    .resolvesOnce({
      NextToken: "more",
      MetricDataResults: [
        {
          Id: "w0",
          StatusCode: "PartialData",
          Timestamps: [new Date(now - 180000), new Date(now - 60000)],
          Values: [2, 5],
        },
      ],
    })
    .resolves({ MetricDataResults: series });
  await sample(0);
  expect(cm.commandCalls(GetMetricDataCommand).map((c) => c.args[0].input.NextToken)).toEqual([undefined, "more"]);
  const rows = await alertPublishes(store, now);
  expect(rows.filter((r) => r.route === "pager")).toHaveLength(14);
  expect(rows.filter((r) => r.at === new Date(now - 180000).toISOString())).toHaveLength(2);
});

it.each(["PartialData", "Forbidden", "InternalError"] as const)(
  "rejects a watcher ending in %s",
  async (StatusCode) => {
    const { sample, series } = fixture();
    cm.on(GetMetricDataCommand).resolves({
      MetricDataResults: series.map((s, i) => (i === 0 ? { ...s, StatusCode } : s)),
    });
    await expect(sample(0)).rejects.toThrow("INCOMPLETE");
  },
);

it("counts successful watcher invocations and alarm actions once across pages, scans, profiles and restarts", async () => {
  const { store, sample } = fixture();
  await expect(alertPublishes(store, now)).rejects.toThrow("UNREAD");
  await sample(0);
  await Promise.all([
    recordNotice(store, now, "case", "first"),
    recordNotice(store.withProfile("log"), now, "run", "other"),
  ]);
  await recordNotice(store, now, "case", "first");
  await sample(60000);
  const rows = await alertPublishes(store, now + 60000);
  expect(rows).toHaveLength(15);
  expect(rows.filter((r) => r.route === "pager")).toHaveLength(12);
  expect(rows.filter((r) => r.watcher === pagerWatchers(BUCKET, region)[0]?.name)).toHaveLength(9);
  expect(rows.filter((r) => r.at === new Date(now - 120000).toISOString())).toHaveLength(4);
  expect(rows.filter((r) => r.alarmState)).toEqual([
    {
      id: expect.stringMatching(/^[0-9a-f]{64}$/),
      at: new Date(now - 1000).toISOString(),
      route: "notice",
      pending: true,
      watcher,
      alarmState: "OK",
    },
  ]);
  expect(JSON.stringify(rows)).not.toMatch(/operator|example.test|private reason|arn:|11112222/);
  expect(sm.commandCalls(PublishCommand)).toHaveLength(0);
  await expect(alertPublishes(store, now + 3600000)).rejects.toThrow("UNREAD");
});
it("sends one gated current Notice summary on confirmation, including OK, even with overlapping workers", async () => {
  const { sample, store, subscribe } = fixture();
  await sample(0);
  subscribe(true);
  await Promise.all([sample(600000), sample(600000)]);
  await sample(900000);
  const calls = sm.commandCalls(PublishCommand);
  expect(calls).toHaveLength(1);
  const sent = calls[0]?.args[0].input;
  expect(sent).toMatchObject({ TopicArn: topic, Subject: expect.stringContaining("Warden: current alarms") });
  for (const a of alarms) expect(sent?.Message).toContain(`${a.AlarmName}: ${a.StateValue}`);
  expect(sent?.Message).not.toMatch(/operator|example.test|private reason|arn:|11112222/);
  expect((await alertPublishes(store, now + 900000)).filter((r) => r.watcher === "alarm-summary")).toHaveLength(1);
});
it.each(["subscriptions", "current", "incomplete", "conflict", "lost reply", "missing ack", "page two", "bad topic"])(
  "does not duplicate or invent a summary after %s",
  async (failure) => {
    const { sample, subscribe, store } = fixture();
    await sample(0);
    subscribe(true);
    if (failure === "subscriptions") sm.on(ListSubscriptionsByTopicCommand).rejects(new Error("AccessDenied"));
    if (failure === "bad topic")
      sm.on(ListSubscriptionsByTopicCommand).resolves({
        Subscriptions: [{ TopicArn: `${topic}-other`, Protocol: "email", SubscriptionArn: "PendingConfirmation" }],
      });
    if (failure === "current") cm.on(DescribeAlarmsCommand).rejects(new Error("Throttled"));
    if (failure === "page two")
      cm.on(DescribeAlarmsCommand)
        .resolvesOnce({ MetricAlarms: alarms, NextToken: "next" })
        .rejects(new Error("Timeout"));
    if (failure === "incomplete") cm.on(DescribeAlarmsCommand).resolves({ MetricAlarms: alarms.slice(1) });
    if (failure === "conflict") vi.spyOn(store, "putBytesConditional").mockRejectedValueOnce(new Error("AccessDenied"));
    if (failure === "lost reply") sm.on(PublishCommand).rejects(new Error("Timeout"));
    if (failure === "missing ack") sm.on(PublishCommand).resolves({});
    await expect(sample(60000)).rejects.toThrow();
    const uncertain = ["lost reply", "missing ack"].includes(failure);
    expect(sm.commandCalls(PublishCommand)).toHaveLength(uncertain ? 1 : 0);
    subscribe(true);
    cm.on(DescribeAlarmsCommand).resolves({ MetricAlarms: alarms });
    await sample(120000);
    expect(sm.commandCalls(PublishCommand)).toHaveLength(1);
    expect((await alertPublishes(store, now + 120000)).some((r) => r.watcher === "alarm-summary")).toBe(!uncertain);
  },
);
it.each(["bad count", "missing series", "history page two", "malformed action", "metrics unavailable"])(
  "keeps history unread on %s without losing the confirmation",
  async (failure) => {
    const { sample, store, series, subscribe } = fixture();
    await sample(0);
    subscribe(true);
    if (failure === "bad count")
      cm.on(GetMetricDataCommand).resolves({ MetricDataResults: series.map((r) => ({ ...r, Values: [-1] })) });
    if (failure === "missing series") cm.on(GetMetricDataCommand).resolves({ MetricDataResults: series.slice(1) });
    if (failure === "metrics unavailable") cm.on(GetMetricDataCommand).rejects(new Error("AccessDenied"));
    if (failure === "history page two")
      cm.on(DescribeAlarmHistoryCommand)
        .resolvesOnce({ AlarmHistoryItems: [], NextToken: "next" })
        .rejects(new Error("Timeout"));
    if (failure === "malformed action")
      cm.on(DescribeAlarmHistoryCommand).resolves({ AlarmHistoryItems: [{ AlarmName: watcher, HistoryData: "{" }] });
    await expect(sample(60000)).rejects.toThrow("INCOMPLETE");
    await expect(alertPublishes(store, now + 60000)).rejects.toThrow("UNREAD");
    expect(sm.commandCalls(PublishCommand)).toHaveLength(1);
  },
);

it("never replays on initial confirmed discovery or an empty route", async () => {
  const { sample, subscribe } = fixture();
  subscribe(true);
  await sample(0);
  subscribe(false);
  await sample(300000);
  sm.on(ListSubscriptionsByTopicCommand).resolves({ Subscriptions: [] });
  await sample(600000);
  subscribe(true);
  await sample(900000);
  expect(sm.commandCalls(PublishCommand)).toHaveLength(0);
});

it("rejects a repeated subscription cursor before recording confirmation", async () => {
  const { sample } = fixture();
  sm.on(ListSubscriptionsByTopicCommand).resolves({ Subscriptions: [], NextToken: "same" });
  await expect(sample(0)).rejects.toThrow("PAGES_INCOMPLETE");
  expect(sm.commandCalls(PublishCommand)).toHaveLength(0);
});

it("reads only the overlap after a complete sample and backfills after an incomplete one", async () => {
  const { sample } = fixture();
  await sample(0);
  await sample(300000);
  expect(cm.commandCalls(DescribeAlarmHistoryCommand).at(-1)?.args[0].input.StartDate).toEqual(new Date(now - 900000));
  cm.on(GetMetricDataCommand).rejects(new Error("Timeout"));
  await expect(sample(600000)).rejects.toThrow("INCOMPLETE");
  await expect(sample(900000)).rejects.toThrow("INCOMPLETE");
  expect(cm.commandCalls(DescribeAlarmHistoryCommand).at(-1)?.args[0].input.StartDate).toEqual(
    new Date("2026-12-08T23:45:00Z"),
  );
});

const historyKey = `wardensec/${INSTANCE}/notify/alert-publishes.json`;
const checkpoint = historyKey.replace(".json", "-checkpoint.json");
const hour = 3600000;
it("keeps home watcher and Notice rows readable when global metrics are outside egress", async () => {
  const { sample, store, series, bucket } = fixture();
  const home = "eu-west-1";
  const regions = new Set<string>();
  const count = pagerWatchers(BUCKET, home).filter((r) => r.region === home).length;
  cm.on(GetMetricDataCommand).resolves({ MetricDataResults: series.slice(0, count) });
  const input = {
    region: home,
    egressRegions: [home],
    cloud: (r: string) => {
      regions.add(r);
      if (r !== home) throw new Error("outside scope");
      return cloud;
    },
  };
  await sample(0, input);
  await recordNotice(store, now, "run", "mail");
  await sample(300000, input);
  expect(regions).toEqual(new Set([home]));
  expect((await alertPublicationReport(store, now + 300000)).globalGap).toBe("us-east-1");
  expect(bucket.getJson(checkpoint)).toMatchObject({ globalGap: "us-east-1", incomplete: false });
  const rows = await alertPublishes(store, now + 300000);
  expect(rows.some((r) => r.route === "pager")).toBe(true);
  expect(rows.some((r) => r.watcher === "run")).toBe(true);
});
it("requests only the installed alarm names even with over 2000 unrelated actions", async () => {
  const { sample, store } = fixture();
  cm.on(DescribeAlarmHistoryCommand).callsFake((input) =>
    input.AlarmName
      ? { AlarmHistoryItems: [] }
      : {
          AlarmHistoryItems: Array.from({ length: 100 }, () => ({ AlarmName: "other" })),
          NextToken: String(Number(input.NextToken ?? 0) + 1),
        },
  );
  await sample(0);
  expect(
    cm
      .commandCalls(DescribeAlarmHistoryCommand)
      .map((c) => c.args[0].input.AlarmName)
      .sort(),
  ).toEqual(installAlarmPath({ state_bucket: BUCKET }).alarms);
  expect((await alertPublishes(store, now)).length).toBe(12);
});
it("ignores Failed-only actions at a different timestamp", async () => {
  const { sample, store, action } = fixture();
  cm.on(DescribeAlarmHistoryCommand, { AlarmName: watcher }).resolves({ AlarmHistoryItems: [action("Failed")] });
  await sample(0);
  expect((await alertPublishes(store, now)).some((r) => r.alarmState)).toBe(false);
});
it("ignores Deleted during both pending and confirmed discovery", async () => {
  const { sample } = fixture();
  const sub = (SubscriptionArn: string) => ({ TopicArn: topic, Protocol: "email", SubscriptionArn });
  const feed = (value: string) =>
    sm.on(ListSubscriptionsByTopicCommand).resolves({ Subscriptions: [sub("Deleted"), sub(value)] });
  feed("PendingConfirmation");
  await sample(0);
  feed(`${topic}:11111111-1111-4111-8111-111111111111`);
  await sample(300000);
  expect(sm.commandCalls(PublishCommand)).toHaveLength(1);
});
it("bounds even a single huge series without blocking confirmation or accepted sends", async () => {
  const { sample, store, subscribe, series, bucket } = fixture();
  const metrics = (at: number, n: number) =>
    cm.on(GetMetricDataCommand).resolves({
      MetricDataResults: series.map((r, i) => ({ ...r, Timestamps: [new Date(at)], Values: [i === 0 ? n : 0] })),
    });
  metrics(now - 60000, 50000);
  await sample(0);
  subscribe(true);
  metrics(now + 60000, 2400);
  await sample(300000);
  await recordNotice(store, now + 310000, "run", "recent");
  const rows = await alertPublishes(store, now + 310000);
  expect(rows).toHaveLength(4096);
  expect((await alertPublicationReport(store, now + 310000)).truncated).toBe(true);
  expect(AlertHistory.safeParse({ v: 2, rows: [...rows, rows[0]], truncatedUntil: 0, lostUntil: 0 }).success).toBe(
    false,
  );
  expect(rows.filter((r) => r.at === new Date(now + 60000).toISOString())).toHaveLength(2400);
  expect(rows.filter((r) => r.watcher === "run" || r.watcher === "alarm-summary")).toHaveLength(2);
  expect(sm.commandCalls(PublishCommand)).toHaveLength(1);
  expect(bucket.getJson(historyKey)).toMatchObject({ truncatedUntil: expect.any(Number) });
});
it("reserves the confirmation independently when the row write fails", async () => {
  const { sample, bucket, subscribe, series } = fixture();
  await sample(0);
  subscribe(true);
  cm.on(GetMetricDataCommand).resolves({ MetricDataResults: series.map((r) => ({ ...r, Values: [2, 3] })) });
  bucket.failPut = (k) => (k === historyKey ? new Error("storage refused") : null);
  await expect(sample(300000)).rejects.toThrow();
  expect(sm.commandCalls(PublishCommand)).toHaveLength(1);
  bucket.failPut = () => null;
  await sample(600000);
  expect(sm.commandCalls(PublishCommand)).toHaveLength(1);
});
it("retains 47-hour rows and prunes 49-hour rows in storage and on read", async () => {
  const { sample, store, bucket } = fixture();
  cm.on(DescribeAlarmHistoryCommand).resolves({ AlarmHistoryItems: [] });
  cm.on(GetMetricDataCommand).callsFake(({ MetricDataQueries }) => ({
    MetricDataResults: MetricDataQueries.map(({ Id }: { Id: string }) => ({
      Id,
      StatusCode: "Complete",
      Timestamps: [],
      Values: [],
    })),
  }));
  await sample(0);
  await recordNotice(store, now, "case", "old");
  await sample(47 * hour);
  expect(await alertPublishes(store, now + 47 * hour)).toHaveLength(1);
  await sample(49 * hour);
  expect(await alertPublishes(store, now + 49 * hour)).toEqual([]);
  expect(bucket.getJson(historyKey)).toMatchObject({ rows: [] });
});
it("does not rewrite unchanged receipt bytes on twelve successive ticks", async () => {
  const { sample, bucket, subscribe, store } = fixture();
  subscribe(true);
  for (let i = 0; i < 12; i++) await sample(i * 300000);
  expect(bucket.versions.get(historyKey)).toHaveLength(1);
  expect((await alertPublishes(store, now + 3300000)).length).toBeGreaterThan(0);
});
it("keeps a failed acknowledged write incomplete across successful ticks until the gap ages out", async () => {
  const { sample, store, bucket } = fixture();
  await sample(0);
  bucket.failPut = (k) => (k === historyKey ? new Error("denied") : null);
  await expect(recordNotice(store, now + 1000, "case", "missing")).rejects.toThrow();
  bucket.failPut = () => null;
  await sample(60000);
  await expect(alertPublishes(store.withProfile("full"), now + 60000)).rejects.toThrow("UNREAD");
});
it("merges twelve contending writers without losing or repeating an acknowledgement", async () => {
  const { sample, store } = fixture();
  await sample(0);
  await Promise.all(Array.from({ length: 12 }, (_, i) => recordNotice(store, now + 1000, "case", String(i))));
  expect((await alertPublishes(store, now + 2000)).filter((r) => r.watcher === "case")).toHaveLength(12);
});
it("resets corrupt content by its observed version and preserves an incomplete reading", async () => {
  const { sample, bucket, store } = fixture();
  bucket.objects.set(historyKey, Buffer.from("{"));
  await expect(alertPublishes(store, now)).rejects.toThrow("UNREAD");
  await sample(0);
  expect(bucket.puts.get(historyKey)?.ifMatch).toBeTruthy();
  expect(bucket.getJson(historyKey)).toMatchObject({ rows: expect.any(Array) });
  await expect(alertPublishes(store, now)).rejects.toThrow("UNREAD");
  await recordNotice(store, now + 1, "run", "new");
  await sample(300000);
  expect(bucket.getJson(historyKey)).toMatchObject({
    rows: expect.arrayContaining([expect.objectContaining({ watcher: "run" })]),
  });
});
it("marks a late backfill inside the previous pending interval after confirmation", async () => {
  const { store } = fixture();
  const input = {
    store,
    gate: { packs: [], canaries: [] },
    actions: [],
    publish: async () => "published",
    current: async () => alarms.map((a) => ({ name: a.AlarmName, state: a.StateValue })),
  };
  const counts = { pending: 1, confirmed: 0 };
  await sampleAlerts({ ...input, counts, now });
  await sampleAlerts({ ...input, counts, now: now + 300000, incomplete: true });
  await sampleAlerts({
    ...input,
    counts: { pending: 0, confirmed: 1 },
    now: now + 600000,
    actions: [
      { id: "a".repeat(64), at: new Date(now + 120000).toISOString(), route: "notice", watcher, alarmState: "OK" },
    ],
  });
  expect((await alertPublishes(store, now + 600000)).find((r) => r.watcher === watcher)?.pending).toBe(true);
});

it("keeps a failed acknowledgement visible when both writes fail until storage recovers", async () => {
  const { sample, store, bucket } = fixture();
  await sample(0);
  bucket.failPut = () => new Error("unavailable");
  await expect(recordNotice(store, now + 1, "case", "lost")).rejects.toThrow();
  bucket.failPut = () => null;
  await sample(300000);
  expect(bucket.getJson(checkpoint)).toMatchObject({ noticeGapUntil: now + 1 + 48 * hour });
  await expect(alertPublishes(store, now + 300000)).rejects.toThrow("UNREAD");
});

it("replays a pending interval stored by the previous producer once", async () => {
  const { sample, bucket, subscribe } = fixture();
  bucket.putJson(historyKey, { v: 1, sampled: now, pendingSince: now, incomplete: false, rows: [] });
  subscribe(true);
  await sample(300000);
  await sample(600000);
  expect(sm.commandCalls(PublishCommand)).toHaveLength(1);
});

it("a newer pending reading cancels a stale confirmation claim", async () => {
  const { store } = fixture();
  const publish = vi.fn(async () => "claimed");
  const base = {
    store,
    gate: { packs: [], canaries: [] },
    actions: [],
    publish,
    current: async () => alarms.map((a) => ({ name: a.AlarmName, state: a.StateValue })),
  };
  const waiting = { ...base, counts: { pending: 1, confirmed: 0 } };
  await sampleAlerts({ ...waiting, now });
  await sampleAlerts({
    ...base,
    counts: { pending: 0, confirmed: 1 },
    now: now + 300000,
    current: async () => {
      await sampleAlerts({ ...waiting, now: now + 600000 });
      return base.current();
    },
  });
  expect(publish).not.toHaveBeenCalled();
});

it.each([
  ["wardensec-obs-block-missing", "check missing run metrics"],
  ["wardensec-runs-incomplete", "review incomplete scans"],
  ["wardensec-coverage-low", "check scan coverage"],
  ["wardensec-notice-new", "review new notices"],
  ["unknown", "check unavailable data"],
  ["ok", "all states OK"],
  ["multiple", "review 4 alarms"],
])("uses one bounded confirmation digest for %s", async (active, action) => {
  const { sample, subscribe } = fixture();
  await sample(0);
  subscribe(true);
  cm.on(DescribeAlarmsCommand).resolves({
    MetricAlarms: alarms.map((alarm) => ({
      ...alarm,
      StateValue:
        active === alarm.AlarmName || active === "multiple"
          ? "ALARM"
          : active === "unknown"
            ? "INSUFFICIENT_DATA"
            : "OK",
      StateReason: "private details",
    })),
  });
  await sample(60000);
  const sends = sm.commandCalls(PublishCommand);
  expect(sends).toHaveLength(1);
  const { Subject, Message } = sends[0]?.args[0].input ?? {};
  expect(Subject).toContain(action);
  expect(Subject?.length).toBeLessThan(100);
  expect(Message).toContain("2026-12-09T04:06:00.000Z");
  expect(Message).toContain("wardensec-notice-new OK at 2026-12-09T04:04:59.000Z");
  expect(Message).toContain("warden status");
  expect(Message).not.toMatch(/private|operator|example.test|arn:|11112222|wardensec-watch/);
  expect(Message?.split("\n").length).toBeLessThanOrEqual(12);
});

it("checks the added subject against the mail gate before reserving confirmation", async () => {
  const { sample, subscribe } = fixture();
  await sample(0);
  subscribe(true);
  await expect(sample(60000, { gate: { packs: [], canaries: ["review 3 alarms"] } })).rejects.toThrow("REFUSED");
  expect(sm.commandCalls(PublishCommand)).toHaveLength(0);
  await sample(120000);
  expect(sm.commandCalls(PublishCommand)).toHaveLength(1);
});

it("bounds confirmation history to the latest observed publish per Notice alarm", async () => {
  const { sample, subscribe, action } = fixture();
  await sample(0);
  subscribe(true);
  const rows = Array.from({ length: 80 }, (_, i) => ({ ...action("Succeeded"), Timestamp: new Date(now - i * 1000) }));
  const pager = {
    ...action("Succeeded"),
    Timestamp: new Date(now + 1000),
    HistoryData: action("Succeeded").HistoryData.replace("wardensec-notice", "wardensec-pager"),
  };
  cm.on(DescribeAlarmHistoryCommand, { AlarmName: watcher }).resolves({ AlarmHistoryItems: [...rows, pager] });
  await sample(60000);
  const message = sm.commandCalls(PublishCommand)[0]?.args[0].input.Message;
  expect(message?.split("\n").filter((line) => line.includes(" OK at "))).toEqual([
    "wardensec-notice-new OK at 2026-12-09T04:05:00.000Z",
  ]);
});

it.each(["denied", "future"])("labels %s history while retaining current alarm states", async (failure) => {
  const { sample, subscribe, action } = fixture();
  await sample(0);
  subscribe(true);
  if (failure === "denied") cm.on(DescribeAlarmHistoryCommand).rejects(new Error("AccessDenied"));
  else
    cm.on(DescribeAlarmHistoryCommand, { AlarmName: watcher }).resolves({
      AlarmHistoryItems: [{ ...action("Succeeded"), Timestamp: new Date(now + 61000) }],
    });
  await expect(sample(60000)).rejects.toThrow("INCOMPLETE");
  const message = sm.commandCalls(PublishCommand)[0]?.args[0].input.Message;
  expect(message).toContain("Recent alarm history was unavailable");
  expect(message).toContain("wardensec-notice-new: OK");
});

it("gives each native watcher a distinct fixed heading with the event class before any rule code", () => {
  const headings = new Set<string>();
  for (const template of ["edge", "hub", "hub-global"]) {
    const url = new URL(`../../infra/cloudformation/wardensec-${template}.yaml`, import.meta.url);
    const resources = parseTemplate(readFileSync(url, "utf8")).Resources as Record<string, CfnObject>;
    for (const r of Object.values(resources)) {
      if (r.Type !== "AWS::Events::Rule") continue;
      const p = r.Properties as CfnObject;
      for (const target of p.Targets as CfnObject[]) {
        if (target.Id !== "pager") continue;
        const transformer = target.InputTransformer as CfnObject;
        const contextual = p.Name === "wardensec-watch-lane" || p.Name === "wardensec-watch-sbom";
        expect(Object.keys(transformer).sort()).toEqual(
          contextual ? ["InputPathsMap", "InputTemplate"] : ["InputTemplate"],
        );
        const text = JSON.parse(String(transformer.InputTemplate)) as string;
        const heading = text.slice(0, text.indexOf("."));
        expect(heading).not.toMatch(/[<>]/);
        expect(heading.length).toBeLessThan(100);
        expect(headings.has(heading), heading).toBe(false);
        headings.add(heading);
        expect(text).toContain("warden status");
        if (heading.startsWith("Warden: Check ") || heading.startsWith("Warden: Review ")) {
          expect(heading).toContain(String(p.Name).replace(/^wardensec-/, ""));
        } else if (heading.startsWith("Notice: Check the installer")) {
          expect(heading).toContain(String(p.Name).endsWith("-global") ? "global watcher" : "hub watcher");
        } else if (!String(p.Name).startsWith("wardensec-watch-stack")) {
          expect(heading).not.toMatch(/^Warden: (?:watch-|edge-w)/);
        }
      }
    }
  }
  expect(headings.size).toBe(pagerWatchers(BUCKET, region).length);
});

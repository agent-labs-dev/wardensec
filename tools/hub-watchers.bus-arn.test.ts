import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeCtx } from "../src/collectors/aws/__fixtures__/context.js";
import { collectLaneObjects } from "../src/collectors/aws/trail-stream.js";
import { Clock, LANE, PRIORITY, Queues, Store } from "../src/lane/__fixtures__/worker.js";
import { runCycle, SeenIds } from "../src/lane/drain.js";
import { ACCT, context, messageBody, SCOPE, T0, uuid } from "../src/lane/rules/__fixtures__/lane.js";
import { evaluate } from "../src/lane/rules/index.js";
import { LaneWindow } from "../src/lane/window.js";
import { laneGaps } from "../src/selfcheck/lane.js";
import { type CfnObject, type CfnValue, normalise, parseTemplate } from "./cfn.js";
import { type EventPattern, matchesEvent } from "./event-match.js";

// The calls that change an EventBridge rule take the name of its bus or the bus's ARN, and CloudTrail records what the
// caller wrote. The page for a change of the live reader's rules has to come either way: once the rule is off, the live
// reader gets no event that could tell of it.

const HUB = "111122223333";
const REGION = "eu-central-1";
const CFN = "cloudformation.amazonaws.com";
const busArn = (name: string) => `arn:aws:events:${REGION}:${HUB}:event-bus/${name}`;

const file = join(import.meta.dirname, "..", "infra", "cloudformation", "wardensec-hub.yaml");
const resources = parseTemplate(readFileSync(file, "utf8")).Resources as Record<string, CfnObject>;
const watcher = resources.LaneWatcherRule as CfnObject;
const pattern = normalise((watcher.Properties as CfnObject).EventPattern as CfnValue, {
  pseudo: { "AWS::Partition": "aws", "AWS::AccountId": HUB, "AWS::Region": REGION },
  refs: { DeployRoleSuffix: "" },
  getAtts: {},
  conditions: {},
}) as EventPattern;

const role = (name: string, invokedBy?: string) => ({
  type: "AssumedRole",
  arn: `arn:aws:sts::${HUB}:assumed-role/${name}/s`,
  sessionContext: { sessionIssuer: { type: "Role", arn: `arn:aws:iam::${HUB}:role/${name}` } },
  ...(invokedBy === undefined ? {} : { invokedBy }),
});

const pages = (eventName: string, eventBusName: string | undefined, userIdentity: object = role("operator")) =>
  matchesEvent(pattern, {
    source: "aws.events",
    "detail-type": "AWS API Call via CloudTrail",
    account: HUB,
    region: REGION,
    detail: {
      eventSource: "events.amazonaws.com",
      eventName,
      requestParameters: {
        [/Targets$/.test(eventName) ? "rule" : "name"]: "wardensec-lane-in",
        ...(eventBusName === undefined ? {} : { eventBusName }),
      },
      userIdentity,
    },
  });

const CALLS = ["PutRule", "DeleteRule", "DisableRule", "PutTargets", "RemoveTargets"];

describe("the page for a change of the live reader's rules", () => {
  it.each(CALLS)("%s, with the bus by name and by ARN", (call) => {
    expect(pages(call, "wardensec-trail")).toBe(true);
    expect(pages(call, busArn("wardensec-trail"))).toBe(true);
  });

  it.each(CALLS)("%s stays quiet on another bus and on the install's own deployment", (call) => {
    for (const bus of [
      undefined,
      "orders",
      busArn("orders"),
      busArn("team-wardensec-trail"),
      busArn("wardensec-trail-2"),
    ])
      expect(pages(call, bus), String(bus)).toBe(false);
    expect(pages(call, busArn("wardensec-trail"), role("Wardensec-Deploy", CFN))).toBe(false);
  });
});

// PutTargets can keep the queue and change what each message says. This input transformer keeps the event's id and
// caller and gives every event one harmless name. The queue gets a message for each event, so the alarm
// wardensec-lane-undelivered stays quiet too.
const PATHS: Readonly<Record<string, string>> = {
  source: "$.source",
  type: "$.detail-type",
  account: "$.account",
  region: "$.region",
  id: "$.detail.eventID",
  service: "$.detail.eventSource",
  time: "$.detail.eventTime",
  caller: "$.detail.userIdentity",
};
const TEMPLATE =
  '{"source":<source>,"detail-type":<type>,"account":<account>,"region":<region>,"detail":{"eventID":<id>,' +
  '"eventName":"TagResource","eventSource":<service>,"eventTime":<time>,"readOnly":false,"userIdentity":<caller>}}';

/** The message EventBridge sends for an event: each placeholder becomes the JSON value at its path. */
const renamed = (body: string) =>
  TEMPLATE.replace(/<([a-z]+)>/g, (_, name: string) => {
    const path = (PATHS[name] as string).slice(2).split(".");
    return JSON.stringify(path.reduce<unknown>((v, k) => (v as Record<string, unknown>)[k], JSON.parse(body)));
  });

/** What the live rules, the live reader and, an hour later, the daily gap check say about one event. */
async function reported(id: string, body: string): Promise<string[]> {
  const clock = new Clock();
  const sqs = new Queues(clock);
  const store = new Store();
  const window = new LaneWindow();
  const said: string[] = [];
  sqs.send(LANE, body);
  const cycle = await runCycle({
    cycleId: "20261020T080500Z-0a1b2c3d",
    clock: clock.read,
    budgetMs: 60_000,
    scope: SCOPE,
    queues: { priority: PRIORITY, lane: LANE },
    sqs,
    store,
    seen: new SeenIds(),
    rules: (e) => evaluate(e, window, context()),
    fetch: () => Promise.resolve("found" as const),
    handOff: (hits) => {
      said.push(...hits.map((h) => h.rule));
      return Promise.resolve({ casesSeeded: hits.length, plansRequested: 0, budgetStops: 0 });
    },
  });
  const lane = {
    list: (prefix: string) => Promise.resolve([...store.objects.keys()].filter((k) => k.startsWith(prefix))),
    get: (key: string) => Promise.resolve(store.objects.get(key) as Uint8Array),
  };
  const now = "2026-10-20T09:00:00.000Z";
  const { ctx } = makeCtx({ region: "us-east-1" });
  const options = { now, window_hours: 6, families: [], routeEvidence: true };
  const kept = await collectLaneObjects(ctx, { lane }, () => undefined, options);
  const gaps = laneGaps({
    horizon: Date.parse(now) - 15 * 60_000,
    scopes: [{ account: ACCT, region: "us-east-1", sampleRead: true, integrityComplete: true }],
    sample: [{ account: ACCT, region: "us-east-1", eventId: id, at: T0 }],
    integrity: [],
    laneIds: kept.route_ids ?? new Set(),
    laneComplete: kept.complete,
  });
  return [...said, ...cycle.findings.map((f) => f.code), ...gaps.signals.map((s) => s.code)];
}

describe("a target that gives every event another name", () => {
  it("hides a stopped trail from the live rules and the gap check, so the page has to come", async () => {
    const id = uuid();
    const stopped = messageBody({ id, name: "StopLogging", source: "cloudtrail.amazonaws.com", rp: { name: "main" } });
    expect(await reported(id, stopped)).toEqual(["LR-01"]);
    expect(await reported(id, "{}")).toEqual(["LANE_GAP"]);
    expect(await reported(id, renamed(stopped))).toEqual([]);
    expect(pages("PutTargets", busArn("wardensec-trail"))).toBe(true);
  });
});

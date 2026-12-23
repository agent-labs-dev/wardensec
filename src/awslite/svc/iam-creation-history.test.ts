import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { answer, Fake, serviceOptions } from "../../testing/__fixtures__/awslite-fake.js";
import { cloudTrailClient } from "./cloudtrail.js";
import { type HistoryQuery, readCreationPage } from "./cloudtrail-lookup.js";

const fixture = readFileSync(new URL("./__fixtures__/iam-creation-history.json", import.meta.url), "utf8");
const start = Date.parse("2026-11-01T00:00:00Z");
const query: HistoryQuery = { account: "000000000000", name: "CreateUser", start, end: start + 86_400_000 };
const id = "00000000-0000-4000-8000-000000000001";
const principal = "arn:aws:iam::000000000000:role/example";
const now = () => query.end + 3_600_000;
const dated = (status: number, text: string) => {
  const res = answer(status, text);
  return { ...res, headers: { ...res.headers, date: new Date(now()).toUTCString() } };
};
const read = (text: string, bounds = query, status = 200) =>
  readCreationPage(cloudTrailClient(serviceOptions(async () => dated(status, text))), bounds, null, now);

it("reads a recorded-shape IAM creation and binds the query and both event layers", async () => {
  expect(await read("{}")).toEqual({ ok: false, reason: "unreadable page" });
  expect(await read(fixture)).toEqual({ ok: true, events: [{ id, principal, at: start }], next: null });
  expect(await read(fixture, { ...query, name: "CreateRole" })).toEqual({ ok: true, events: [], next: null, gaps: 1 });
  expect(await read(fixture, { ...query, account: "000000000001" })).toEqual({
    ok: true,
    events: [],
    next: null,
    gaps: 1,
  });
  expect(await read(fixture.replace("us-east-1", "us-east-2"))).toEqual({ ok: true, events: [], next: null, gaps: 1 });
  const failed = fixture.replace('\\"readOnly\\":false', '\\"errorCode\\":\\"AccessDenied\\",\\"readOnly\\":false');
  expect(await read(failed)).toEqual({ ok: true, events: [], next: null });
});

it("includes the lower bound, preserves milliseconds, excludes the upper bound, and refuses earlier rows", async () => {
  const mid = fixture.replace("1793491200", "1793491200.001").replace("00:00:00Z", "00:00:00.001Z");
  expect(await read(mid)).toEqual({ ok: true, events: [{ id, principal, at: start + 1 }], next: null });
  expect(await read(mid, { ...query, end: start + 1 })).toEqual({ ok: true, events: [], next: null });
  expect(await read(mid, { ...query, start: start + 2 })).toEqual({ ok: true, events: [], next: null, gaps: 1 });
});

it("keeps throttling and permission refusals distinct from empty coverage", async () => {
  expect(await read('{"__type":"ThrottlingException","Message":"example"}', query, 400)).toEqual({
    ok: false,
    reason: "throttled",
  });
  for (const status of [400, 403]) {
    expect(await read('{"__type":"AccessDeniedException","Message":"example"}', query, status)).toEqual({
      ok: false,
      reason: "denied",
    });
  }
  expect(await read('{"__type":"InvalidNextTokenException"}', query, 400)).toEqual({
    ok: false,
    reason: "cursor expired",
  });
  expect(await read('{"__type":"InvalidParameterException"}', query, 400)).toEqual({
    ok: false,
    reason: "unreadable page",
  });
});

it("keeps the next cursor and good events among malformed envelopes and bodies", async () => {
  const wrapped = JSON.parse(fixture);
  const good = wrapped.Events[0];
  wrapped.Events.push({ ...good, CloudTrailEvent: "{" }, { ...good, EventTime: null });
  wrapped.NextToken = "resume";
  expect(await read(JSON.stringify(wrapped))).toEqual({
    ok: true,
    events: [{ id, principal, at: start }],
    next: "resume",
    gaps: 2,
  });
});

it("signs the exact filtered interval and checks each event name independently", async () => {
  const wire = new Fake(() => dated(200, fixture));
  expect((await readCreationPage(cloudTrailClient(serviceOptions(wire.transport)), query, "resume", now)).ok).toBe(
    true,
  );
  expect(wire.json()).toEqual({
    LookupAttributes: [{ AttributeKey: "EventName", AttributeValue: query.name }],
    StartTime: query.start / 1000,
    EndTime: query.end / 1000,
    MaxResults: 50,
    NextToken: "resume",
  });
  for (const [from, to] of [
    ['"EventName": "CreateUser"', '"EventName": "CreateRole"'],
    ['\\"eventName\\":\\"CreateUser\\"', '\\"eventName\\":\\"CreateRole\\"'],
  ]) {
    const changed = fixture.replace(from ?? "", to ?? "");
    expect(changed).not.toBe(fixture);
    expect(await read(changed)).toEqual({ ok: true, events: [], next: null, gaps: 1 });
  }
});

it("holds when the service clock says the query end has not settled", async () => {
  const at = new Date(query.end + 30 * 60_000);
  const response = answer(200, fixture);
  const trail = cloudTrailClient(
    serviceOptions(
      async () => ({
        ...response,
        headers: { ...response.headers, date: new Date(at.getTime() - 60_000).toUTCString() },
      }),
      { now: () => at },
    ),
  );
  expect(await readCreationPage(trail, query, null, () => at.getTime())).toEqual({
    ok: false,
    reason: "unreadable page",
  });
});

it("ignores a positively identified Transfer Family CreateUser", async () => {
  const transfer = fixture.replaceAll("iam.amazonaws.com", "transfer.amazonaws.com");
  expect(await read(transfer)).toEqual({ ok: true, events: [], next: null });
  for (const host of [
    "transfer.example.com",
    "transfer.amazonaws.com.example",
    "-transfer.amazonaws.com",
    "transfer-.amazonaws.com",
  ])
    expect(await read(transfer.replaceAll("transfer.amazonaws.com", host))).toMatchObject({ gaps: 1 });
  expect(await read(transfer.replace("transfer.amazonaws.com", "iam.amazonaws.com"))).toMatchObject({ gaps: 1 });
});

function creation(name: "CreateUser" | "CreateRole", source: string, changes: Record<string, unknown> = {}) {
  const row = JSON.parse(fixture).Events[0];
  const raw = { ...JSON.parse(row.CloudTrailEvent), eventName: name, eventSource: source, ...changes };
  return { ...row, EventName: name, EventSource: source, CloudTrailEvent: JSON.stringify(raw) };
}

it.each([
  ["CreateUser", "identitystore"],
  ["CreateUser", "transferx"],
  ["CreateUser", "elasticache"],
  ["CreateRole", "redshift"],
] as const)("skips %s from %s without losing the IAM event or cursor", async (name, service) => {
  const page = {
    Events: [creation(name, `${service}.amazonaws.com`), creation(name, "iam.amazonaws.com")],
    NextToken: "more",
  };
  expect(await read(JSON.stringify(page), { ...query, name })).toEqual({
    ok: true,
    events: [{ id, principal, at: start }],
    next: "more",
  });
});

it.each(["AwsApiCall", "AwsServiceEvent"])("ignores a verified service-created IAM role (%s)", async (eventType) => {
  const role = creation("CreateRole", "iam.amazonaws.com", {
    eventType,
    userIdentity: { type: "AWSService", invokedBy: "sso.amazonaws.com" },
  });
  expect(await read(JSON.stringify({ Events: [role] }), { ...query, name: "CreateRole" })).toEqual({
    ok: true,
    events: [],
    next: null,
  });
});

it.each(["CreateUser", "CreateRole"] as const)("keeps malformed %s events as gaps", async (name) => {
  const iam = (changes: Record<string, unknown>) => creation(name, "iam.amazonaws.com", changes);
  const service = { type: "AWSService", invokedBy: "sso.amazonaws.com" };
  const Events = [
    iam({ eventSource: "transfer.amazonaws.com" }),
    iam({ userIdentity: { type: "AWSService" } }),
    iam({ userIdentity: { ...service, invokedBy: "sso.amazonaws.com.example" } }),
    iam({ userIdentity: { ...service, arn: "bad" } }),
    iam({ userIdentity: { type: "IAMUser", invokedBy: "sso.amazonaws.com" } }),
    iam({ eventType: "AwsServiceEvent" }),
    iam({ userIdentity: service, errorMessage: "unexpected" }),
    iam({ userIdentity: service, recipientAccountId: "123456789012" }),
    iam({ userIdentity: service, eventType: "NotAnEvent" }),
  ];
  expect(await read(JSON.stringify({ Events }), { ...query, name })).toEqual({
    ok: true,
    events: [],
    next: null,
    gaps: Events.length,
  });
});

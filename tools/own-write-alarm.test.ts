import { describe, expect, it } from "vitest";
import { laneStore } from "../src/cli/lane.js";
import { world } from "../src/lane/__fixtures__/worker.js";
import { ACCT, ROLE, uuid } from "../src/lane/rules/__fixtures__/lane.js";
import { laneCycle } from "../src/lane/run.js";
import { fakeBucket, silentLog } from "../src/state/__fixtures__/fakes.js";
import { StateStore } from "../src/state/s3.js";
import { publish, sumOf } from "../src/testing/cwfilter.js";
import { type CfnObject, normalise } from "./cfn.js";
import { loadTemplate, TEMPLATES, type Template } from "./policy-docs.js";

// wardensec-unexpected-write is the page for a stolen Warden session. It goes off when a Warden role writes something
// that Warden itself never writes, and it reads the log group of a CloudTrail trail. A trail that records S3 object
// writes puts a record there for each object that Warden stores in its own buckets, all day long. Those records must
// not count. If they do, the alarm goes on with the first object and stays on, and a thief's write changes nothing.
//
// These tests run the real live reader over the real state store, and take the filter, the alarm and the hub role's
// permissions from the real template. They simulate two things that AWS does: CloudTrail writes one record for each
// call, and CloudWatch counts the records in each period.

const MINUTE = 60_000;
const INSTALL = "wardensec";
const STATE = `wardensec-state-${ACCT}-${INSTALL}`;

const resource = (template: string, id: string) =>
  (loadTemplate(TEMPLATES.find((t) => t.name === template) as Template).Resources as Record<string, CfnObject>)[id]
    ?.Properties as CfnObject;
const props = (id: string) => resource("hub", id);
const rendered = (value: unknown) =>
  normalise(value as Parameters<typeof normalise>[0], {
    pseudo: { "AWS::Partition": "aws", "AWS::AccountId": ACCT, "AWS::Region": "us-east-1" },
    refs: {
      HubRole: String(props("HubRole").RoleName),
      SpokeRoleName: "Wardensec-Spoke-ReadOnly",
      InstallId: INSTALL,
      StateBucket: STATE,
    },
    getAtts: {},
    conditions: { HasFlowLogBucket: true },
  });

const HUB = ROLE(String(props("HubRole").RoleName));
const SPOKE = ROLE("Wardensec-Spoke-ReadOnly");

/** What CloudTrail records for one S3 write call: an object call is a data event, any other call is management. */
function record(who: object, eventName: string, bucketName: string, over: object = {}): string {
  const object = eventName.endsWith("Object");
  return JSON.stringify({
    eventVersion: "1.11",
    userIdentity: who,
    eventTime: "2026-10-20T08:00:00Z",
    eventSource: "s3.amazonaws.com",
    eventName,
    awsRegion: "us-east-1",
    requestParameters: { bucketName, ...(object ? { key: "wardensec/wardensec/x" } : {}) },
    eventID: uuid(),
    readOnly: false,
    eventType: "AwsApiCall",
    managementEvent: !object,
    recipientAccountId: ACCT,
    eventCategory: object ? "Data" : "Management",
    ...over,
  });
}

const filter = props("TrailUnexpectedWriteFilter");
const transform = (filter.MetricTransformations as CfnObject[])[0] as CfnObject;
const spec = {
  pattern: String(rendered(filter.FilterPattern)),
  value: String(transform.MetricValue),
  defaultValue: Number(transform.DefaultValue),
};
const counts = (line: string) => sumOf(publish(spec, [line])) === 1;

/** The periods in which the alarm goes from OK to ALARM. It pages at that moment, and only then. */
function pages(sent: readonly { at: number; line: string }[], minutes: number): number[] {
  const alarm = props("TrailUnexpectedWriteAlarm");
  const period = Number(alarm.Period) * 1000;
  expect([alarm.Statistic, alarm.ComparisonOperator, alarm.EvaluationPeriods, alarm.TreatMissingData]).toEqual([
    "Sum",
    "GreaterThanOrEqualToThreshold",
    1,
    "notBreaching",
  ]);
  const over = Array.from({ length: Math.ceil((minutes * MINUTE) / period) }, (_, n) => {
    const lines = sent.filter((r) => Math.floor(r.at / period) === n).map((r) => r.line);
    return (sumOf(publish(spec, lines)) ?? 0) >= Number(alarm.Threshold);
  });
  return over.flatMap((on, n) => (on && over[n - 1] !== true ? [n] : []));
}

/** The object writes of a live reader that has nothing to do, for this long. */
async function idleReader(minutes: number): Promise<{ at: number; line: string }[]> {
  const trace: string[] = [];
  const bucket = fakeBucket(trace, STATE);
  const state = new StateStore({ s3: bucket.client, bucket: STATE, instance_id: INSTALL, log: silentLog });
  const w = world({ store: laneStore(state) });
  await w.lease.tryAcquire();
  const start = w.clock.read();
  const sent: { at: number; line: string }[] = [];
  let last: string | null = null;
  for (;;) {
    const from = trace.length;
    last = (await laneCycle(w.d, last)).cycleId;
    const at = w.clock.read() - start;
    if (at >= minutes * MINUTE) return sent;
    const puts = trace.slice(from).filter((call) => call.startsWith("s3:put "));
    sent.push(...puts.map(() => ({ at, line: record(HUB, "PutObject", STATE) })));
  }
}

describe("the alarm for a write that Warden does not make", () => {
  it("stays off while the live reader stores its own objects", async () => {
    const sent = await idleReader(30);
    expect(sent.length).toBeGreaterThan(30);
    expect(pages(sent, 30)).toEqual([]);
  });

  it("pages for one real write in the middle of that work", async () => {
    const theft = { at: 17 * MINUTE, line: record(HUB, "PutBucketPolicy", "orders") };
    expect(pages([...(await idleReader(30)), theft], 30)).toEqual([3]);
  });

  it("leaves out the object writes that the hub role's boundary allows, in each of its buckets", () => {
    const boundary = resource("boundaries", "Boundary").PolicyDocument as { Statement: CfnObject[] };
    const deny = boundary.Statement.filter((s) => s.Effect === "Deny" && s.Action === "s3:PutObject");
    const buckets = deny
      .flatMap((s) => rendered(s.NotResource) as string[])
      .map((arn) => arn.replace(/^arn:aws:s3:::([^/]+)\/.*$/, "$1").replace("*", "us-east-1"));
    expect(buckets.sort()).toEqual([
      `wardensec-advisories-${ACCT}-${INSTALL}-n`,
      `wardensec-athena-${ACCT}-us-east-1-${INSTALL}`,
      `wardensec-spool-${ACCT}-${INSTALL}`,
      STATE,
    ]);
    for (const bucket of buckets) expect(counts(record(HUB, "PutObject", bucket)), bucket).toBe(false);
  });

  it.each([
    ["a management call of the hub role", record(HUB, "PutBucketPolicy", STATE)],
    ["a management call of the spoke role", record(SPOKE, "PutBucketPolicy", "orders")],
    ["an object in someone else's bucket", record(HUB, "PutObject", "orders")],
    ["an object in a bucket with a similar name", record(HUB, "PutObject", `${STATE}-copy`)],
    ["an object in Warden's bucket of signed records", record(HUB, "PutObject", `wardensec-authority-${ACCT}-x-g01`)],
    ["an object by the spoke role, which writes none", record(SPOKE, "PutObject", STATE)],
    ["the deletion of an object in Warden's own bucket", record(HUB, "DeleteObject", STATE)],
    [
      "an object write whose bucket the record does not name",
      record(HUB, "PutObject", STATE, { requestParameters: null }),
    ],
  ])("still counts %s", (_, line) => {
    expect(counts(line)).toBe(true);
  });

  it("still leaves out reads and the ledger's own stream", () => {
    expect(counts(record(HUB, "GetObject", "orders", { readOnly: true }))).toBe(false);
    expect(counts(record(HUB, "CreateLogStream", "", { eventSource: "logs.amazonaws.com" }))).toBe(false);
  });
});

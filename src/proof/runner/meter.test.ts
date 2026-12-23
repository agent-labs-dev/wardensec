import { describe, expect, it } from "vitest";
import {
  checkOrderCost,
  createdArns,
  HIGH_HOURLY,
  HIGH_HOURS,
  inventory,
  LAKE_MARGIN,
  LAKE_PER_GB,
  lakeLine,
  type ModelPriceTable,
  type ProofRow,
  planCost,
  reading,
  spendGuard,
} from "./meter.js";

const RUN = "abc123";
const ACCOUNT = "222222222222";
const PRICES: ModelPriceTable = {
  per_tokens: 1_000_000,
  models: { "anthropic.claude-sonnet-4-6": { input: 3, output: 15 } },
};

const row = (over: Partial<ProofRow>): ProofRow => ({
  eventID: "e-1",
  eventTime: "2026-10-30T12:00:00Z",
  eventSource: "s3.amazonaws.com",
  eventName: "CreateBucket",
  awsRegion: "eu-west-1",
  recipientAccountId: ACCOUNT,
  errorCode: null,
  requestParameters: null,
  responseElements: null,
  resources: [],
  ...over,
});

// Every row here is one the canonical query selected, so every row is a proof principal's.
const proof = (): boolean => true;

describe("the run's inventory: tagged resources and create rows, together", () => {
  it("names what a create row made, from its resources or its request and answer", () => {
    expect(createdArns(row({ requestParameters: { bucketName: `wdp-${RUN}-b1` } }))).toEqual([
      `arn:aws:s3:::wdp-${RUN}-b1`,
    ]);
    expect(
      createdArns(
        row({
          eventSource: "ec2.amazonaws.com",
          eventName: "RunInstances",
          responseElements: { instancesSet: { items: [{ instanceId: "i-0abc" }, { instanceId: "i-0def" }] } },
        }),
      ),
    ).toEqual([`arn:aws:ec2:eu-west-1:${ACCOUNT}:instance/i-0abc`, `arn:aws:ec2:eu-west-1:${ACCOUNT}:instance/i-0def`]);
    expect(
      createdArns(
        row({
          eventSource: "iam.amazonaws.com",
          eventName: "CreateRole",
          responseElements: { role: { arn: `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/wdp-${RUN}-r` } },
        }),
      ),
    ).toEqual([`arn:aws:iam::${ACCOUNT}:role/wardensec-proof/wdp-${RUN}-r`]);
    expect(
      createdArns(
        row({ eventSource: "ssm.amazonaws.com", eventName: "PutParameter", requestParameters: { name: "/wdp-x/p" } }),
      ),
    ).toEqual([`arn:aws:ssm:eu-west-1:${ACCOUNT}:parameter/wdp-x/p`]);
    expect(createdArns(row({ resources: [{ ARN: "arn:aws:sqs:eu-west-1:222222222222:q" }] }))).toEqual([
      "arn:aws:sqs:eu-west-1:222222222222:q",
    ]);
  });

  // Acceptance (brief 16, U6): an untagged create row is inventoried and priced high.
  it("inventories an untagged create row, flags it, and prices it high", () => {
    const tagged = [{ arn: `arn:aws:s3:::wdp-${RUN}-b1`, since: "2026-10-30T11:00:00Z" }];
    const rows = [
      row({ eventID: "e-1", requestParameters: { bucketName: `wdp-${RUN}-b1` } }),
      row({
        eventID: "e-2",
        eventSource: "ec2.amazonaws.com",
        eventName: "RunInstances",
        responseElements: { instancesSet: { items: [{ instanceId: "i-0untagged" }] } },
      }),
    ];
    const items = inventory(tagged, rows, proof);
    expect(items).toHaveLength(2);
    const bucket = items.find((i) => i.arn.endsWith("-b1"));
    const instance = items.find((i) => i.arn.endsWith("i-0untagged"));
    expect(bucket).toMatchObject({ tagged: true, created: true, untagged: false, kind: "s3:bucket" });
    expect(instance).toMatchObject({ tagged: false, created: true, untagged: true, kind: "ec2:instance" });

    const r = reading({
      now: "2026-10-30T12:30:00Z",
      ceiling_usd: 100,
      items,
      lake_usd: null,
      model: [],
      prices: PRICES,
    });
    expect(r.untagged).toEqual([`arn:aws:ec2:eu-west-1:${ACCOUNT}:instance/i-0untagged`]);
    const line = r.lines.find((l) => l.what.includes("i-0untagged"));
    expect(line?.what).toMatch(/untagged, priced high/);
    expect(line?.usd).toBeGreaterThanOrEqual(HIGH_HOURLY * HIGH_HOURS);
    expect(r.verdict).toBe("ok");
  });

  it("keeps a failed create, another principal's create and a non-create out of the inventory", () => {
    const rows = [
      row({ eventID: "f", errorCode: "AccessDenied", requestParameters: { bucketName: "wdp-abc123-denied" } }),
      row({ eventID: "g", eventName: "GetObject", requestParameters: { bucketName: "wdp-abc123-read" } }),
      row({ eventID: "h", requestParameters: { bucketName: "someone-elses" } }),
    ];
    const items = inventory([], rows, (r) => r.eventID !== "h");
    expect(items).toEqual([]);
  });

  it("inventories a create row that names nothing it can resolve, priced high, never dropped", () => {
    const rows = [row({ eventID: "e-9", eventSource: "kafka.amazonaws.com", eventName: "CreateCluster" })];
    const items = inventory([], rows, proof);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ kind: "unresolved", untagged: true });
    const r = reading({
      now: "2026-10-30T12:00:00Z",
      ceiling_usd: 100,
      items,
      lake_usd: null,
      model: [],
      prices: PRICES,
    });
    expect(r.unknown_kinds).toEqual(["unresolved"]);
    expect(r.total_usd).toBeGreaterThanOrEqual(HIGH_HOURLY * HIGH_HOURS);
  });
});

describe("the live meter", () => {
  it("prices held resources by the hour, the fixed Lake line and the model tokens", () => {
    const items = inventory(
      [{ arn: `arn:aws:kms:eu-west-1:${ACCOUNT}:key/k1`, since: "2026-10-30T09:10:00Z" }],
      [],
      proof,
    );
    const r = reading({
      now: "2026-10-30T12:00:00Z",
      ceiling_usd: 50,
      items,
      lake_usd: 4,
      model: [{ model: "us.anthropic.claude-sonnet-4-6", input: 1_000_000, output: 100_000 }],
      prices: PRICES,
    });
    expect(r.lines.map((l) => l.what)).toEqual([
      expect.stringMatching(/^kms:key .* 3 h$/),
      "CloudTrail Lake ingestion (fixed line)",
      "model anthropic.claude-sonnet-4-6: 1000000 in, 100000 out",
    ]);
    expect(r.total_usd).toBeCloseTo(0.0042 + 4 + 4.5, 2);
    expect(r.verdict).toBe("ok");
  });

  it("stops at the ceiling, and prices a model with no price row at the highest row", () => {
    const r = reading({
      now: "2026-10-30T12:00:00Z",
      ceiling_usd: 10,
      items: [],
      lake_usd: 2,
      model: [{ model: "anthropic.claude-unknown-v1:0", input: 1_000_000, output: 0 }],
      prices: { per_tokens: 1_000_000, models: { a: { input: 3, output: 15 }, b: { input: 9, output: 1 } } },
    });
    expect(r.total_usd).toBe(11);
    expect(r.verdict).toBe("stop");
  });
});

describe("the spend guard inside the swarm", () => {
  it("trips the fence once the tick's last reading plus the tokens since reach the ceiling", () => {
    const trips: string[] = [];
    const g = spendGuard({
      ceiling_usd: 10,
      prices: PRICES,
      fixed_usd: () => 9,
      trip: (why) => trips.push(why),
    });
    g.charge("anthropic.claude-sonnet-4-6", { inputTokens: 100_000, outputTokens: 10_000 });
    expect(trips).toEqual([]);
    g.charge("anthropic.claude-sonnet-4-6", { inputTokens: 200_000, outputTokens: 20_000 });
    expect(trips).toEqual([expect.stringMatching(/^cost ceiling: /)]);
    expect(g.model_usd()).toBeCloseTo(1.35, 5);
  });
});

describe("the cost plan and the order", () => {
  it("sizes the Lake line from the trail's last 24 hours, the window and the margin", () => {
    const l = lakeLine({
      accounts: [
        { account: "111111111111", bytes_24h: 2e9 },
        { account: ACCOUNT, bytes_24h: 1e9 },
      ],
      window_hours: 12,
    });
    expect(l.gb).toBeCloseTo(3 * 0.5 * LAKE_MARGIN, 6);
    expect(l.usd).toBeCloseTo(3 * 0.5 * LAKE_MARGIN * LAKE_PER_GB, 6);
  });

  it("anchors on Lake when its line fits under the ceiling with the rest", () => {
    const p = planCost({ ceiling_usd: 100, estimate_usd: 20, lake_usd: 30, trail_validated: true });
    expect(p).toMatchObject({ ok: true, anchor: "lake", total_usd: 50 });
  });

  // Acceptance (brief 16, U6): a Lake line over the ceiling refuses the order and selects the trail fallback.
  it("refuses an order whose Lake line is over the ceiling, and plans the trail fallback instead", () => {
    const plan = planCost({ ceiling_usd: 40, estimate_usd: 10, lake_usd: 55, trail_validated: true });
    expect(plan).toMatchObject({ ok: true, anchor: "trail", total_usd: 10 });
    if (plan.ok) expect(plan.note).toMatch(/Lake line alone .* over the ceiling/);
    expect(checkOrderCost({ ceiling_usd: 40, estimate_usd: 10, lake_usd: 55, anchor: "lake" })).toMatch(
      /Lake line alone .* over the ceiling/,
    );
    expect(checkOrderCost({ ceiling_usd: 40, estimate_usd: 10, lake_usd: 55, anchor: "trail" })).toBeNull();
  });

  it("refuses an estimate at or over the ceiling, and leaves a run with no anchor private", () => {
    // The Lake line alone fits, so Lake is the anchor; with the rest it does not, so the order cannot be signed.
    expect(planCost({ ceiling_usd: 30, estimate_usd: 10, lake_usd: 20, trail_validated: true })).toMatchObject({
      ok: false,
    });
    expect(planCost({ ceiling_usd: 30, estimate_usd: 31, lake_usd: 1, trail_validated: true })).toMatchObject({
      ok: false,
    });
    expect(planCost({ ceiling_usd: 30, estimate_usd: 5, lake_usd: 40, trail_validated: false })).toMatchObject({
      ok: true,
      anchor: "none",
    });
    expect(checkOrderCost({ ceiling_usd: 30, estimate_usd: 10, lake_usd: 20, anchor: "lake" })).toMatch(/ceiling/);
    expect(checkOrderCost({ ceiling_usd: 0, estimate_usd: 0, lake_usd: 0, anchor: "trail" })).toMatch(/ceiling/);
  });
});

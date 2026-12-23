import {
  CloudTrailClient,
  DescribeTrailsCommand,
  GetEventSelectorsCommand,
  GetTrailStatusCommand,
} from "@aws-sdk/client-cloudtrail";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EvidenceSource } from "../../model/evidence.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { ACCOUNT, accessDenied, HOME_REGION, makeCtx, offlineClients } from "./__fixtures__/context.js";
import { collectCloudTrailPosture } from "./cloudtrail-posture.js";

const ct = mockClient(CloudTrailClient);
const TRAIL_ARN = `arn:aws:cloudtrail:${HOME_REGION}:${ACCOUNT}:trail/org-trail`;
const NOW = "2026-09-08T06:00:00.000Z";

function trailMocks(deliveredAt: Date | undefined, isLogging = true) {
  ct.on(DescribeTrailsCommand).resolves({
    trailList: [
      {
        Name: "org-trail",
        TrailARN: TRAIL_ARN,
        HomeRegion: HOME_REGION,
        IsMultiRegionTrail: true,
        IsOrganizationTrail: true,
        LogFileValidationEnabled: true,
        CloudWatchLogsLogGroupArn: `arn:aws:logs:${HOME_REGION}:${ACCOUNT}:log-group:org-trail:*`,
        KmsKeyId: `arn:aws:kms:${HOME_REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000000`,
        S3BucketName: "org-trail-bucket",
      },
    ],
  });
  ct.on(GetTrailStatusCommand).resolves({
    IsLogging: isLogging,
    LatestDeliveryTime: deliveredAt,
    LatestCloudWatchLogsDeliveryTime: deliveredAt,
  });
  ct.on(GetEventSelectorsCommand).resolves({
    TrailARN: TRAIL_ARN,
    AdvancedEventSelectors: [{ Name: "mgmt", FieldSelectors: [{ Field: "eventCategory", Equals: ["Management"] }] }],
  });
}

describe("cloudtrail-posture collector", () => {
  beforeEach(() => ct.reset());
  afterEach(() => ct.reset());

  it("refuses the global scope", async () => {
    const { ctx, sink } = makeCtx();
    await expect(collectCloudTrailPosture(ctx, { clients: offlineClients() }, sink)).rejects.toThrow(/per region/);
  });

  it("reads trails, status and selectors in the home region and passes C9 on fresh delivery", async () => {
    trailMocks(new Date("2026-09-08T05:52:00Z"));
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectCloudTrailPosture(ctx, { clients: offlineClients() }, sink, { now: NOW });
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "cloudtrail-posture",
      region: HOME_REGION,
      status: "OK",
      pages: 3,
      api_calls: 3,
    });
    expect(r.c9).toMatchObject({ control_id: "C9", status: "PASS", observed: { lag_minutes: 8 } });
    expect(r.trails).toEqual([
      expect.objectContaining({
        trail_arn: TRAIL_ARN,
        is_multi_region: true,
        is_organization_trail: true,
        log_file_validation: true,
        is_logging: true,
        latest_delivery_time: "2026-09-08T05:52:00.000Z",
        has_event_selectors: true,
        read_management: true,
        s3_bucket: "org-trail-bucket",
      }),
    ]);
    expect(pages.map((p) => p.source.api)).toEqual([
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus",
      "cloudtrail:GetEventSelectors",
    ]);
    for (const p of pages) expect(EvidenceSource.parse(p.source)).toEqual(p.source);
    expect(pages[0]?.source.request).toEqual({ includeShadowTrails: true });
    expect(ct.commandCalls(DescribeTrailsCommand)[0]?.args[0].input).toEqual({ includeShadowTrails: true });
    expect(pages[1]?.body).toMatchObject({ TrailARN: TRAIL_ARN, IsLogging: true });
  });

  it.each([HOME_REGION, "eu-west-1"])("reads the member's organization shadow in %s", async (region) => {
    const arn = `arn:aws:cloudtrail:${HOME_REGION}:999988887777:trail/org-trail`;
    ct.on(DescribeTrailsCommand).resolves({ trailList: [] });
    ct.on(DescribeTrailsCommand, { includeShadowTrails: true }).resolves({
      trailList: [{ TrailARN: arn, HomeRegion: HOME_REGION, IsMultiRegionTrail: true, IsOrganizationTrail: true }],
    });
    ct.on(GetTrailStatusCommand, { Name: arn }).resolves({ IsLogging: true, LatestDeliveryTime: new Date(NOW) });
    ct.on(GetEventSelectorsCommand, { TrailName: arn }).resolves({ EventSelectors: [] });
    const { ctx, sink } = makeCtx({ region });
    const result = await collectCloudTrailPosture(ctx, { clients: offlineClients() }, sink, { now: NOW });
    expect(result.c9.status).toBe("PASS");
    expect(result.trails).toMatchObject([{ trail_arn: arn, is_logging: true }]);
  });

  it("stale delivery is PARTIAL(DeliveryLag) with the lag observed", async () => {
    trailMocks(new Date("2026-09-08T04:00:00Z"));
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectCloudTrailPosture(ctx, { clients: offlineClients() }, sink, { now: NOW });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "DeliveryLag", next_token_exhausted: true });
    expect(r.c9).toMatchObject({ status: "FAIL", observed: { lag_minutes: 120 } });
  });

  // GetTrailStatus answers for the Region it is called in: an organization trail's copy in a Region with nothing to
  // deliver shows an old LatestDeliveryTime and no error. That is not a lagging read.
  describe("a trail read outside its home Region", () => {
    const OTHER = "eu-north-1";
    const ORG_ARN = `arn:aws:cloudtrail:${HOME_REGION}:999988887777:trail/org-trail`;
    const shadow = (status: Record<string, unknown>) => {
      ct.on(DescribeTrailsCommand).resolves({
        trailList: [
          { TrailARN: ORG_ARN, HomeRegion: HOME_REGION, IsMultiRegionTrail: true, IsOrganizationTrail: true },
        ],
      });
      ct.on(GetTrailStatusCommand).resolves({ IsLogging: true, ...status } as never);
      ct.on(GetEventSelectorsCommand).resolves({
        EventSelectors: [{ ReadWriteType: "All", IncludeManagementEvents: true }],
      });
    };
    const read = (region: string) => {
      const { ctx, sink } = makeCtx({ region });
      return collectCloudTrailPosture(ctx, { clients: offlineClients() }, sink, { now: NOW });
    };

    it("an idle Region with no error recorded is OK, C9 NA, never DeliveryLag", async () => {
      shadow({
        LatestDeliveryTime: new Date("2026-09-07T22:50:00Z"),
        LatestDeliveryAttemptTime: "2026-09-07T22:50:00Z",
        LatestDeliveryAttemptSucceeded: "2026-09-07T22:50:00Z",
        LatestNotificationAttemptTime: "",
        LatestNotificationAttemptSucceeded: "",
      });
      const r = await read(OTHER);
      expect(r.receipt).toMatchObject({ status: "OK" });
      expect(r.c9).toMatchObject({
        status: "NA",
        observed: { reason: "home_region_elsewhere", logging_trails: 1, lag_minutes: 430 },
      });
      expect(r.trails).toMatchObject([{ delivery_fault: false }]);
    });

    it("the same staleness in the home Region stays PARTIAL(DeliveryLag)", async () => {
      shadow({ LatestDeliveryTime: new Date("2026-09-08T04:00:00Z") });
      const r = await read(HOME_REGION);
      expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "DeliveryLag" });
      expect(r.c9).toMatchObject({ status: "FAIL", observed: { lag_minutes: 120 } });
    });

    it.each([
      ["a delivery error", { LatestDeliveryError: "AccessDenied" }],
      ["a notification error", { LatestNotificationError: "NotFound" }],
      [
        "a last attempt that did not succeed",
        { LatestDeliveryAttemptTime: "2026-09-08T05:00:00Z", LatestDeliveryAttemptSucceeded: "2026-09-07T22:50:00Z" },
      ],
    ])("an old delivery with %s is PARTIAL(DeliveryLag)", async (_, fault) => {
      shadow({ LatestDeliveryTime: new Date("2026-09-07T22:50:00Z"), ...fault });
      const r = await read(OTHER);
      expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "DeliveryLag" });
      expect(r.c9.status).toBe("FAIL");
      expect(r.trails).toMatchObject([{ delivery_fault: true }]);
    });
  });

  it.each(["WriteOnly", "ReadOnly", "All"] as const)("reads basic %s management selectors", async (mode) => {
    trailMocks(new Date("2026-09-08T05:52:00Z"));
    ct.on(GetEventSelectorsCommand).resolves({
      EventSelectors: [{ ReadWriteType: mode, IncludeManagementEvents: true }],
    });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectCloudTrailPosture(ctx, { clients: offlineClients() }, sink, { now: NOW });
    expect(r.trails[0]?.read_management).toBe(mode !== "WriteOnly");
  });

  it("a region without trails is OK with C9 NA; a denied DescribeTrails is FAILED(AccessDenied)", async () => {
    ct.on(DescribeTrailsCommand).resolves({ trailList: [] });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const empty = await collectCloudTrailPosture(ctx, { clients: offlineClients() }, sink, { now: NOW });
    expect(empty.receipt).toMatchObject({ status: "OK", pages: 1, items: 0 });
    expect(empty.c9.status).toBe("NA");

    ct.on(DescribeTrailsCommand).rejects(accessDenied());
    const denied = await collectCloudTrailPosture(
      makeCtx({ region: HOME_REGION }).ctx,
      { clients: offlineClients() },
      sink,
      { now: NOW },
    );
    expect(denied.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      expected_actions_denied: ["cloudtrail:DescribeTrails"],
    });
    expect(denied.trails).toEqual([]);
  });

  it("a denied GetTrailStatus is PARTIAL(AccessDenied) and the trail counts as not delivering", async () => {
    trailMocks(new Date("2026-09-08T05:52:00Z"));
    ct.on(GetTrailStatusCommand).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectCloudTrailPosture(ctx, { clients: offlineClients() }, sink, { now: NOW });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      expected_actions_denied: ["cloudtrail:GetTrailStatus"],
    });
    expect(r.trails[0]?.is_logging).toBeNull();
    expect(r.c9.status).toBe("NA");
    expect(pages.map((p) => p.source.api)).toEqual(["cloudtrail:DescribeTrails", "cloudtrail:GetEventSelectors"]);
  });
});

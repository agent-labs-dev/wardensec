import { expect, it } from "vitest";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { normaliseCtx } from "../../rules/__fixtures__/vulns.js";
import { ACCT, event, T0 } from "./__fixtures__/lane.js";
import { lr01, readLaneTrail } from "./lr-01.js";

it("hands off trail changes unless both reads prove the first additive delivery", async () => {
  const region = "us-east-1";
  const trailArn = `arn:aws:cloudtrail:${region}:${ACCT}:trail/audit`;
  const cloudWatchLogsLogGroupArn = `arn:aws:logs:${region}:${ACCT}:log-group:audit:*`;
  const cloudWatchLogsRoleArn = `arn:aws:iam::${ACCT}:role/Delivery`;
  const e = event({
    name: "UpdateTrail",
    source: "cloudtrail.amazonaws.com",
    rp: { name: "audit", cloudWatchLogsLogGroupArn, cloudWatchLogsRoleArn },
  });
  const ctx = normaliseCtx({ account: ACCT, region, observed_at: new Date(T0 - 1000).toISOString() });
  const previous = normaliseEvidence(
    "cloudtrail.trail",
    {
      TrailARN: trailArn,
      HomeRegion: region,
      Status: { IsLogging: true },
      S3BucketName: "bucket",
      IsOrganizationTrail: false,
      IsMultiRegionTrail: true,
      LogFileValidationEnabled: true,
      IncludeGlobalServiceEvents: true,
    },
    ctx,
  );
  if (!previous.ok) throw new Error(previous.detail);
  const client = {
    describeTrails: async () => [
      {
        name: "audit",
        trailArn,
        homeRegion: region,
        isMultiRegionTrail: true,
        isOrganizationTrail: false,
        includeGlobalServiceEvents: true,
        logFileValidationEnabled: true,
        s3BucketName: "bucket",
        s3KeyPrefix: null,
        cloudWatchLogsLogGroupArn,
        cloudWatchLogsRoleArn,
        kmsKeyId: null,
        snsTopicArn: null,
        snsTopicName: null,
        hasCustomEventSelectors: false,
        hasInsightSelectors: false,
      },
    ],
    getTrailStatus: async () => ({
      isLogging: true,
      startLoggingTime: null,
      stopLoggingTime: null,
      latestDeliveryTime: null,
      latestDeliveryError: null,
      latestCloudWatchLogsDeliveryError: null,
      latestCloudWatchLogsDeliveryTime: null,
      latestDigestDeliveryTime: null,
      latestDigestDeliveryError: null,
    }),
  };
  const read = await readLaneTrail(
    e,
    ctx.keyed,
    async () => [previous.record],
    client,
    () => T0 + 2000,
  );
  expect(lr01(e)).toMatchObject([{ severity: "critical" }]);
  expect(lr01(e, read)).toEqual([]);
  expect(lr01({ ...e }, read)).toHaveLength(1);
  const changed = await readLaneTrail(
    e,
    ctx.keyed,
    async () => [previous.record],
    {
      ...client,
      describeTrails: async () => (await client.describeTrails()).map((t) => ({ ...t, s3BucketName: "elsewhere" })),
    },
    () => T0 + 2000,
  );
  expect(lr01(e, changed)).toHaveLength(1);
});

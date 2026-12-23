import { gunzipSync } from "node:zlib";
import { expect, it } from "vitest";
import { TRAIL_BUCKET, TRAIL_BUCKET_REGION } from "../collectors/aws/__fixtures__/s3.js";
import { coversObjectData } from "../collectors/aws/cloudtrail-posture.js";
import { LAG_QUERY, UNION_RECORDS_QUERY } from "../collectors/aws/trail-stream-queries.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { OTHER_ACCOUNT } from "../model/__fixtures__/samples.js";
import { SnapshotManifest, stateKeys } from "../model/manifest.js";
import { sha256Hex } from "../model/primitives.js";
import { Snapshot } from "../state/s3.js";
import {
  CONSOLE_ONLY_ESTATE_CONFIG_YAML,
  deterministicRandom,
  ENV,
  HOME_REGION,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
  NO_SLACK_PIN,
  TRAIL_LOG_GROUP_ARN,
} from "./__fixtures__/estate.js";
import { eventFamilies } from "./collect.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";
import { selectStream } from "./trail-source.js";

it("only resolves the installed group signed for the hub and an active regional route", () => {
  const trail = {
    trail_arn: `arn:aws:cloudtrail:${HOME_REGION}:${HUB}:trail/watch`,
    home_region: HOME_REGION,
    is_multi_region: true,
    is_organization_trail: false,
    log_file_validation: true,
    log_group_arn: TRAIL_LOG_GROUP_ARN,
    kms_key_id: null,
    s3_bucket: null,
    is_logging: true,
    latest_delivery_time: null,
    latest_cwlogs_delivery_time: null,
    delivery_fault: false,
    has_event_selectors: true,
    read_management: true,
    write_management: true,
  };
  const config = {
    source: "auto" as const,
    log_group_arn: "auto",
    lookup_seconds_per_scope: 120,
    trail_bucket_region: [],
    trail_stream: { max_gb_scanned_per_hour: 1 },
  };
  const routes = new Map([
    [`${HUB}/${HOME_REGION}`, [trail]],
    [`${OTHER_ACCOUNT}/${HOME_REGION}`, [trail]],
  ]);
  for (const digest of [null, sha256Hex("different")]) expect(selectStream(config, HUB, routes, digest)).toBeNull();
  const selected = selectStream(config, HUB, routes, sha256Hex("org-trail"));
  expect(selected?.group).toBe("org-trail");
  expect(selected?.trails.size).toBe(1);
  trail.is_logging = false;
  expect(selectStream(config, HUB, routes, sha256Hex("org-trail"))).toBeNull();
});

it("requires full object read and write selectors for absence", () => {
  const simple = (prefix: string, mode: string) => ({
    EventSelectors: [{ ReadWriteType: mode, DataResources: [{ Type: "AWS::S3::Object", Values: [prefix] }] }],
  });
  expect(coversObjectData(simple("arn:aws:s3:::", "All"))).toBe(true);
  expect(coversObjectData(simple("arn:aws:s3:::bucket/", "All"))).toBe(false);
  expect(coversObjectData(simple("arn:aws:s3:::", "ReadOnly"))).toBe(false);
  expect(
    coversObjectData({
      AdvancedEventSelectors: [
        {
          FieldSelectors: [
            { Field: "eventCategory", Equals: ["Data"] },
            { Field: "resources.type", Equals: ["AWS::S3::Object"] },
            { Field: "eventName", Equals: ["GetObject"] },
          ],
        },
      ],
    }),
  ).toBe(false);
  expect(eventFamilies(["core"], true)).toEqual(expect.arrayContaining(["sign", "object_data"]));
  expect(eventFamilies(["core"])).not.toContain("sign");
});

async function scan(
  source: "auto" | "cwlogs" | "lookup",
  profile: "full" | "log",
  denied = false,
  originInWest = false,
) {
  const estate = makeOfflineEstate();
  estate.scenario.originInWest = originInWest;
  estate.sink.slackPinned = { ...NO_SLACK_PIN };
  const queries: string[] = [];
  const paths = makeEstate({ modelsLock: null, config: CONSOLE_ONLY_ESTATE_CONFIG_YAML, sinkSecrets: null });
  const loaded = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const config = {
    ...loaded,
    config: {
      ...loaded.config,
      scan: { profile },
      cloudtrail: {
        ...loaded.config.cloudtrail,
        source,
        log_group_arn: source === "cwlogs" ? TRAIL_LOG_GROUP_ARN : "auto",
      },
    },
  };
  if (originInWest) {
    config.policy.rules.packs = ["core", "edge"];
    config.policy.assets.sensitive_buckets = [TRAIL_BUCKET];
    config.config.cloudtrail.trail_bucket_region = [TRAIL_BUCKET_REGION];
  }
  estate.scenario.trailStream = (query) => {
    queries.push(query);
    if (denied)
      throw Object.assign(new Error("denied"), { name: "AccessDeniedException", $metadata: { httpStatusCode: 403 } });
    if (query === LAG_QUERY) return [{ n: "3", newest_ms: String(estate.clock.now() - 60_000), p99_ms: "30000" }];
    if (query !== UNION_RECORDS_QUERY) return [];
    return ["Sign", originInWest ? "PutObject" : "GetObject", "GetObject"].map((eventName, i) => ({
      "@message": JSON.stringify({
        eventVersion: "1.09",
        eventID: `00000000-0000-4000-8000-00000000000${i}`,
        eventName,
        eventTime: estate.clock.iso(-2 * 3_600_000),
        awsRegion: eventName === "PutObject" ? TRAIL_BUCKET_REGION : HOME_REGION,
        ...(eventName === "PutObject"
          ? { requestParameters: { bucketName: TRAIL_BUCKET, key: "site/index.html" } }
          : {}),
        recipientAccountId: i === 2 ? "999999999999" : HUB,
        eventSource: i === 0 ? "kms.amazonaws.com" : "s3.amazonaws.com",
        eventCategory: i === 0 ? "Management" : "Data",
        readOnly: eventName !== "PutObject",
        userIdentity: { type: "IAMUser", accountId: HUB, arn: `arn:aws:iam::${HUB}:user/reader` },
      }),
    }));
  };
  installAwsMocks(estate.clock, estate.scenario);
  const result = await runLifecycle({
    config,
    log: createObsLogger({ level: "silent" }),
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("stream"),
    localClocks: { wall: () => estate.clock.now(), mono: () => estate.clock.now() },
    awsTime: (sink) => {
      sink.observe("sts", new Date(estate.clock.now()).toUTCString(), sink.sent());
      return Promise.resolve();
    },
    ...buildStages(estate.deps(1)),
  });
  const scope = profile === "log" ? { instance_id: config.config.instance_id, profile } : config.config.instance_id;
  const manifest = SnapshotManifest.parse(estate.bucket.getJson(stateKeys.manifest(scope, result.run_id)));
  const bytes = estate.bucket.objects.get(stateKeys.snapshot(scope, result.run_id));
  const events = bytes ? Snapshot.parse(JSON.parse(gunzipSync(bytes).toString("utf8"))).events : [];
  return { manifest, events, queries, findings: result.artifacts.findings };
}

it.each([
  ["auto", "full"],
  ["cwlogs", "log"],
] as const)("reads one hub group for %s on a %s run", async (source, profile) => {
  const { manifest, events, queries } = await scan(source, profile);
  expect(queries.filter((q) => q === LAG_QUERY)).toHaveLength(1);
  expect(manifest).toMatchObject({ event_source: "stream", stream_lag_s: 30 });
  expect(manifest.coverage.event_reads?.length).toBeGreaterThan(0);
  for (const r of manifest.coverage.event_reads ?? [])
    expect(r).toMatchObject({ source: "cwlogs", verified: ["sign", "object_data"] });
  expect(events.map((e) => e.event_name).sort()).toEqual(["GetObject", "Sign"]);
  expect(manifest.coverage.receipts.filter((r) => r.collector === "trail-stream")).toHaveLength(1);
});
it.each([false, true])("uses the hub read for an origin in another Region with access denied = %s", async (denied) => {
  const { manifest, findings, events } = await scan("auto", "full", denied, true);
  expect(manifest.coverage.receipts.filter((r) => r.collector === "trail-stream").map((r) => r.region)).toEqual([
    HOME_REGION,
  ]);
  expect(manifest.coverage.regions_by_account[HUB]).toContain(TRAIL_BUCKET_REGION);
  const own = findings.filter((f) => f.account === HUB);
  const writes = own.filter((f) => f.rule_id === "V-037" && f.facts.check === "origin_write");
  const gaps = own.filter((f) => f.rule_id === "V-037" && f.facts.check === "origin_write_unread");
  const unread = own.filter((f) => f.rule_id === "V-027" && f.facts.code === "DATA_UNREAD");
  if (denied) {
    expect(unread).toHaveLength(1);
    expect(gaps).toHaveLength(1);
    expect(writes).toHaveLength(0);
  } else {
    const put = events.find((e) => e.event_name === "PutObject");
    expect(put?.region).toBe(TRAIL_BUCKET_REGION);
    expect(writes).toMatchObject([{ region: TRAIL_BUCKET_REGION, evidence: [{ ref: put?.tid }] }]);
    expect(gaps).toHaveLength(0);
    expect(unread).toHaveLength(0);
  }
});
it.each(["lookup", "auto", "cwlogs"] as const)("keeps %s receipts honest without access", async (source) => {
  const { manifest, queries } = await scan(source, "full", true);
  expect(queries.length).toBe(source === "lookup" ? 0 : 1);
  expect(manifest.coverage.event_reads?.every((r) => !r.verified.length)).toBe(true);
  if (source === "cwlogs")
    expect(
      manifest.coverage.receipts.filter((r) => r.collector === "cloudtrail-events").every((r) => r.status === "FAILED"),
    ).toBe(true);
  else expect(manifest.event_source).toBe("lookup");
});

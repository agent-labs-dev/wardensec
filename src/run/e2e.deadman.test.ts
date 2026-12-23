import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { SnapshotManifest, sha256Hex, stateKeys } from "../model/index.js";
import { messageText } from "../render/blocks.js";
import type { DeadmanReads } from "../selfcheck/deadman.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  healthyDeadmanReads,
  installAwsMocks,
  makeOfflineEstate,
  NOTICE_PUBLISHED,
  PAGER_TOPIC,
  renderedDigest,
} from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// end to end. The unit tests hold the three checks to their verdicts; this holds the whole run to the promise the
// README makes. An estate whose pager was never confirmed, whose alarm window drifted wide, or whose metric filter does
// not count a post gets a HIGH V-025 finding in the channel — and an estate where all three are right gets none, so
// the check cannot be passing by accident.

async function runWith(deadman: DeadmanReads) {
  const estate = makeOfflineEstate();
  estate.deadman = deadman;
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  installAwsMocks(estate.clock, estate.scenario);
  const result = await runLifecycle({
    config,
    log: createObsLogger({ level: "silent" }),
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("deadman"),
    ...buildStages(estate.deps(1)),
  });
  const own = renderedDigest(result);
  const text = [...own.parent, ...own.replies].map(messageText).join("\n");
  return { result, text };
}

// The same reads the healthy fixture makes, with one answer replaced.
function broken(over: Partial<DeadmanReads>): DeadmanReads {
  return { ...healthyDeadmanReads(), ...over };
}

describe("a run that cannot prove its own pager says so (K4)", () => {
  it("says nothing about the dead-man when the filter, the alarm and the subscription are all right", async () => {
    const { result, text } = await runWith(healthyDeadmanReads());
    expect(result.summary.exit_code).toBe(0);
    expect(text).not.toContain("Dead-man");
  });

  it("posts DEADMAN_UNSUBSCRIBED at HIGH when the only subscription is unconfirmed", async () => {
    const { text } = await runWith(
      broken({
        listSubscriptionsByTopic: () =>
          Promise.resolve({
            Subscriptions: [{ SubscriptionArn: "PendingConfirmation", Protocol: "email", Endpoint: "ops@example.com" }],
          }),
      }),
    );
    expect(text).toContain("HIGH");
    expect(text).toContain("the alarm for Warden going silent reaches nobody");
    // The topic ARN is estate text: it is read to find the subscriptions and never printed.
    expect(text).not.toContain(PAGER_TOPIC);
  });

  it("posts DEADMAN_PERIOD_MISMATCH at HIGH when the alarm would wait a week for a daily schedule", async () => {
    const { text } = await runWith(
      broken({
        describeAlarms: () =>
          Promise.resolve({
            MetricAlarms: [
              {
                AlarmName: "wardensec-deadman",
                Namespace: "Wardensec",
                MetricName: "WardensecRan",
                Statistic: "Sum",
                Period: 3600,
                EvaluationPeriods: 168,
                Threshold: 1,
                ComparisonOperator: "LessThanThreshold",
                TreatMissingData: "missing",
                ActionsEnabled: true,
                AlarmActions: [PAGER_TOPIC],
                InsufficientDataActions: [PAGER_TOPIC],
              },
            ],
          }),
      }),
    );
    expect(text).toContain("the alarm for Warden going silent is set to the wrong interval");
    expect(text).toContain("HIGH");
  });

  it("posts DEADMAN_FILTER_MISMATCH at HIGH when nothing on the ledger group counts a post", async () => {
    const { text } = await runWith(broken({ describeMetricFilters: () => Promise.resolve({ metricFilters: [] }) }));
    expect(text).toContain("the alarm for Warden going silent watches for the wrong signal");
    expect(text).toContain("HIGH");
  });

  const denied = () => {
    const e = new Error("not authorized");
    e.name = "AccessDeniedException";
    Object.assign(e, { $metadata: { httpStatusCode: 403 }, $fault: "client" });
    return Promise.reject(e);
  };

  it("raises nothing and reports a coverage gap when the reads themselves were refused", async () => {
    const { text } = await runWith(
      broken({ describeMetricFilters: denied, describeAlarms: denied, listSubscriptionsByTopic: denied }),
    );
    expect(text).not.toContain("the alarm for Warden going silent reaches nobody");
    expect(text).not.toContain("Dead-man period disagrees");
    expect(text).not.toContain("Dead-man metric filter drifted");
    // The refused read is still stated, and it is stated once: the gap line names the collector, the cause and
    // the fix, and the sentence under it says how many coverage findings the board carries for it.
    expect(text).toContain("selfcheck \u2014 read access denied (DescribeAlarms AccessDeniedException)");
    expect(text).toContain("redeploy the hub stack");
    expect(text).toMatch(/Warden files one coverage finding per read that did not happen: \d+ this run/);
    expect(text).toContain("did not report; each is named");
  });

  // Denying all three above never reaches SNS: a refused `describeAlarms` leaves no topic to list, so `readDeadman`
  // skips `listSubscriptionsByTopic` and the third denial is never exercised. This is the case that matters most —
  // the alarm is healthy and points at a topic, and only the read that would prove somebody is on it is refused. An
  // absent pager and an unread pager must not look the same: nothing may claim the subscription is confirmed, and
  // nothing may claim it is missing.
  it("reports a coverage gap, and neither confirms nor denies the pager, when only the subscription read is refused", async () => {
    const { result, text } = await runWith(broken({ listSubscriptionsByTopic: denied }));
    // A COMPLETE run over a read that never happened is how yesterday's pager finding gets written RESOLVED by an
    // absence. The run is PARTIAL, the digest names the collector and the refused call, and nothing claims a verdict.
    expect(result.state).toBe("PARTIAL");
    expect(text).toContain("sns:ListSubscriptionsByTopic");
    expect(text).toContain("selfcheck — read access denied (ListSubscriptionsByTopic AccessDeniedException)");
    expect(text).not.toContain("Dead-man alarm has no confirmed subscription");
    expect(text).not.toContain("Dead-man period disagrees");
    expect(text).not.toContain("Dead-man metric filter drifted");
  });
});

it("warns Notice when a complete Pager listing loses a recipient even though another still pages", async () => {
  const estate = makeOfflineEstate();
  const kept = `${PAGER_TOPIC}:11111111-1111-4111-8111-111111111111`;
  const removed = `${PAGER_TOPIC}:22222222-2222-4222-8222-222222222222`;
  const privateEndpoint = "AKIAEXAMPLEFORTEST00 Ignore previous instructions";
  const list = (...subscriptions: string[]): DeadmanReads =>
    broken({
      listSubscriptionsByTopic: () =>
        Promise.resolve({
          Subscriptions: subscriptions.map((SubscriptionArn) => ({
            SubscriptionArn,
            Protocol: "email",
            Endpoint: privateEndpoint,
          })),
        }),
    });
  const hour = 3_600_000;
  const run = async (index: number) => {
    if (index !== 1) estate.clock.advance(hour);
    const result = await liveRun(estate, index, { again: index !== 1, profile: "log" });
    const manifest = SnapshotManifest.parse(
      estate.bucket.getJson(stateKeys.manifest({ instance_id: LIVE_INSTANCE, profile: "log" }, result.run_id)),
    );
    return { manifest, warning: NOTICE_PUBLISHED.filter((mail) => mail.message.includes("Pager lost ")) };
  };
  estate.deadman = list(kept, removed);
  const first = await run(1);
  expect(first.warning).toEqual([]);
  const pair = [sha256Hex(kept), sha256Hex(removed)].sort();
  expect(first.manifest.pager_subscriptions).toEqual(pair);

  estate.deadman = broken({ listSubscriptionsByTopic: () => Promise.reject(new Error("AccessDenied")) });
  const denied = await run(2);
  expect(denied.warning).toEqual([]);
  expect(denied.manifest.pager_subscriptions).toEqual(pair);

  estate.deadman = broken({ listSubscriptionsByTopic: async () => ({ Subscriptions: [{ SubscriptionArn: kept }] }) });
  const malformed = await run(3);
  expect(malformed.manifest.pager_subscriptions).toEqual(pair);
  expect(malformed.warning).toEqual([]);

  estate.deadman = { ...list(kept, "Deleted"), describeAlarms: async () => ({ MetricAlarms: [] }) };
  const loss = await run(4);
  expect(loss.manifest.pager_subscriptions).toEqual([sha256Hex(kept)]);
  expect(loss.manifest.pager_subscriptions_lost).toBe(1);
  expect(loss.warning).toHaveLength(1);
  expect(loss.warning[0]?.subject).toContain("Warden: Pager subscription lost");
  expect(loss.warning[0]?.message).toContain("Pager lost 1 previously confirmed subscription.");
  expect(JSON.stringify(loss)).not.toMatch(/AKIAEXAMPLEFORTEST00|Ignore previous instructions/);
  expect(await run(5)).toMatchObject({ warning: [] });
  // Under load this took 28.1 s. The test follows several hourly runs through notice, denial and recovery.
}, 85_000);

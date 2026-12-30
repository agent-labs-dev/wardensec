import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { FoldClock } from "../../authority/time.js";
import { stateKeys } from "../../model/index.js";
import { RunDeliveryRecord } from "../../model/run-delivery.js";
import { SLACK_NOTICE_BUDGET_MS, slackWebhookFingerprint } from "../../notify/slack-webhook.js";
import { HUB, makeOfflineEstate } from "../../run/__fixtures__/estate.js";
import { liveRun } from "../../run/__fixtures__/live-runs.js";
import { DAY, keeperId, Ledger, newKey } from "../../testing/authority-ledger.js";
import { ledgerSources } from "../../testing/authority-run.js";
import { consoleHarness, VIEWER } from "../__fixtures__/signing.js";

describe("per-run Slack and webhook delivery wiring from persist_post to Runs routes", () => {
  it("enumerates the transports exercised by the receipt tests", () => {
    const paths = {
      "run/push.ts": [
        "sendSlackNotices:sl.targets",
        "sendSlackWebhook:t, letter",
        "sendSlackWebhook:t, draft",
        "sendWebhooks:[t]",
      ],
      "run/steps/persist_post.ts": ["sendSlackNotices:targets", "sendWebhooks:[target]"],
      "notify/case-outbox.ts": ["sendSlackWebhook:target, draft"],
    };
    for (const [file, expected] of Object.entries(paths)) {
      const source = readFileSync(new URL(`../../${file}`, import.meta.url), "utf8");
      const calls = [
        ...source.matchAll(/await (sendSlackNotices|sendSlackWebhook|sendWebhooks)\(([^,]+),\s*([^,]+)/g),
      ].map(([, fn, target, draft]) => `${fn}:${target?.trim()}${fn === "sendSlackWebhook" ? `, ${draft}` : ""}`);
      expect(calls, file).toEqual(expected);
    }
  });
  it("writes the run delivery receipt during persist_post and renders it on both /runs and /runs/:id", async () => {
    const instance = "aaaaaaac";
    const estate = makeOfflineEstate();
    const actor = keeperId(1);
    const authority = new Ledger(HUB, instance);
    authority.t = estate.clock.now() - 2 * DAY;
    const okUrl = "https://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx";
    const failUrl = "https://hooks.slack.com/services/T0ABC123/B0ABC123/zyxwvutsrqponmlkjihgfedc";
    const skippedUrl = "https://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvw0";
    authority.genesis([newKey(actor)], undefined, {
      channels: [
        { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
        { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: actor },
        {
          channel_id: "C-0000000c",
          role: "report",
          kind: "webhook",
          format: "chat",
          fp: slackWebhookFingerprint(okUrl),
        },
        {
          channel_id: "C-0000000d",
          role: "report",
          kind: "webhook",
          format: "chat",
          fp: slackWebhookFingerprint(failUrl),
        },
        {
          channel_id: "C-0000000e",
          role: "report",
          kind: "webhook",
          format: "chat",
          fp: slackWebhookFingerprint(skippedUrl),
        },
      ],
      egress: { hosts: ["hooks.slack.com"] },
    });

    const attempted: string[] = [];
    const deps: NonNullable<Parameters<typeof liveRun>[2]>["deps"] = {
      authority: () => ledgerSources(authority),
      authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
      slackWebhooks: async () => [okUrl, failUrl, skippedUrl],
      slackTransport: {
        resolve: async () => [{ address: "34.0.0.10", family: 4 }],
        transport: ({ url }) => {
          attempted.push(url.href);
          if (url.href === failUrl) {
            estate.clock.advance(SLACK_NOTICE_BUDGET_MS);
            return Promise.reject(new Error("transport failed"));
          }
          return Promise.resolve({ status: 200 });
        },
      },
    };

    // Advance past 07:00 UTC so the daily report letter is due on this run.
    estate.clock.advance(2 * 3600_000);
    const run = await liveRun(estate, 1, { instance, deps });
    expect(attempted).toEqual([okUrl, failUrl]);
    const stored = estate.bucket.getJson(stateKeys.runDelivery(instance, run.run_id));
    expect(stored).toBeDefined();
    const receipt = RunDeliveryRecord.parse(stored);
    expect(receipt.run_id).toBe(run.run_id);
    expect(receipt.channels).toContainEqual(
      expect.objectContaining({ channel_id: "C-0000000c", kind: "slack", outcome: "sent" }),
    );
    expect(receipt.channels).toContainEqual(
      expect.objectContaining({ channel_id: "C-0000000d", kind: "slack", outcome: "failed" }),
    );

    expect(receipt.channels).toContainEqual(
      expect.objectContaining({ channel_id: "C-0000000e", kind: "slack", outcome: "skipped" }),
    );

    const h = await consoleHarness([], { empty: true, bucket: estate.bucket, instance });
    h.clock.now = new Date(estate.clock.now());

    const list = await h.get(VIEWER, "/runs");
    expect(list.status).toBe(200);
    // The list names only what did not arrive; the page of the run has every channel.
    expect(list.body).not.toContain("Slack C-0000000c: sent at");
    expect(list.body).toContain("Slack C-0000000d: failed at");
    const skipped = "Slack C-0000000e: skipped (sent nothing because the time for notices ran out)";
    expect(list.body).toContain(skipped);

    const detail = await h.get(VIEWER, `/runs/${run.run_id}`);
    expect(detail.status).toBe(200);
    expect(detail.body).toContain("Slack C-0000000c: sent at");
    expect(detail.body).toContain("Slack C-0000000d: failed at");
    expect(detail.body).toContain(skipped);
    estate.bucket.objects.set(stateKeys.post(instance, run.run_id), Buffer.from("{"));
    const mixed = await h.get(VIEWER, "/runs");
    expect(mixed.body).toContain("post record could not be read");
    expect(mixed.body).toContain(skipped);
  }, 60_000);
});

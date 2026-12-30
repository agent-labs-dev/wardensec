import { describe, expect, it } from "vitest";
import { renderRun, renderRuns } from "../console/pages/runs.js";
import { deliveryReceiptWords } from "../console/words/run-delivery.js";
import { dashboardHistory } from "../render/__fixtures__/dashboard.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { type PostRecord, StateStore } from "../state/s3.js";
import { NOT_PUSHED } from "./ledger.js";
import { RunDeliveryRecord, runDeliveryChannels } from "./run-delivery.js";

const RUN_ID = "01JABCDEFGHJKMNPQRSTVWXYZ0";
const AT = "2026-09-10T06:04:30Z";

const POST: PostRecord = {
  run_id: RUN_ID,
  instance_id: INSTANCE,
  posted_at: AT,
  push_status: NOT_PUSHED,
  digest_sha256: "a".repeat(64),
  attempts: 1,
  payloads: 0,
  notice_published: 2,
};

describe("per-run Slack and signed webhook delivery receipt", () => {
  it("reduces courier statements to one outcome per named channel and round-trips through the state store", async () => {
    const channels = runDeliveryChannels(
      [
        { outcome: "delivered", target_id: "sec-ops" },
        { outcome: "skipped", target_id: "sec-ops" },
        { outcome: "failed", target_id: "sec-ops" },
        { outcome: "skipped", target_id: "soc-backup" },
        { outcome: "refused", target_id: "soc-refused" },
      ],
      [{ outcome: "delivered", target_id: "siem-hook" }],
      AT,
    );
    expect(channels).toEqual([
      { channel_id: "siem-hook", kind: "json", outcome: "sent", at: AT },
      {
        channel_id: "sec-ops",
        kind: "slack",
        outcome: "failed",
        counts: { sent: 1, skipped: 1, failed: 1, refused: 0 },
        at: AT,
      },
      { channel_id: "soc-backup", kind: "slack", outcome: "skipped", at: AT },
      { channel_id: "soc-refused", kind: "slack", outcome: "refused", at: AT },
    ]);

    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const record = RunDeliveryRecord.parse({
      v: 1,
      run_id: RUN_ID,
      instance_id: INSTANCE,
      at: AT,
      channels,
    });
    expect(deliveryReceiptWords(record).join(" ")).toContain(
      "1 sent, 1 failed, 1 skipped: the time for notices ran out",
    );
    await store.putRunDelivery(record);
    expect(await store.getRunDelivery(RUN_ID)).toEqual(record);
    expect(await store.getRunDelivery("01JABCDEFGHJKMNPQRSTVWXYZ9")).toBeNull();
  });

  it("counts a sent notice and a skipped notice for the same Slack channel", () => {
    const channels = runDeliveryChannels(
      [
        { outcome: "delivered", target_id: "soc" },
        { outcome: "skipped", target_id: "soc" },
      ],
      [],
      AT,
    );
    const lines = deliveryReceiptWords({ v: 1, run_id: RUN_ID, instance_id: INSTANCE, at: AT, channels });
    expect(lines).toEqual(["Slack soc: 1 sent, 1 skipped: the time for notices ran out at 10 Sep 2026, 06:04:30 UTC."]);
  });

  it("names what did not arrive on the runs list, and every recorded channel outcome on run detail", () => {
    const first = dashboardHistory().runs[0];
    if (first === undefined) throw new Error("fixture history");
    const row = { ...first, run_id: RUN_ID };
    const history = { schema_version: 1 as const, runs: [row] };
    const delivery = RunDeliveryRecord.parse({
      v: 1,
      run_id: RUN_ID,
      instance_id: INSTANCE,
      at: AT,
      channels: [
        { channel_id: "siem-hook", kind: "json", outcome: "sent", at: AT },
        { channel_id: "sec-ops", kind: "slack", outcome: "failed", at: AT },
        { channel_id: "soc-backup", kind: "slack", outcome: "skipped", at: AT },
      ],
    });

    const list = renderRuns({
      history,
      historyReadable: true,
      listing: [{ run_id: RUN_ID, manifest: true, post: true, started: true }],
      posts: new Map([[RUN_ID, POST]]),
      deliveries: new Map([[RUN_ID, delivery]]),
      page: 1,
    }).body;
    const detail = renderRun({
      runId: RUN_ID,
      summary: row,
      manifest: null,
      post: POST,
      delivery,
      input: null,
    }).body;

    for (const html of [list, detail]) {
      expect(html).toContain("Slack sec-ops: failed at 10 Sep 2026, 06:04:30 UTC.");
      expect(html).toContain(
        "Slack soc-backup: skipped (sent nothing because the time for notices ran out) at 10 Sep 2026, 06:04:30 UTC.",
      );
      expect(html).not.toContain("Slack soc-backup: refused");
    }
    expect(detail).toContain("Webhook siem-hook: sent at 10 Sep 2026, 06:04:30 UTC.");
    expect(list).not.toContain("siem-hook");
  });

  it("reports an absent receipt as not recorded rather than not sent", () => {
    const first = dashboardHistory().runs[0];
    if (first === undefined) throw new Error("fixture history");
    const row = { ...first, run_id: RUN_ID };
    const history = { schema_version: 1 as const, runs: [row] };

    const list = renderRuns({
      history,
      historyReadable: true,
      listing: [{ run_id: RUN_ID, manifest: true, post: true, started: true }],
      posts: new Map([[RUN_ID, POST]]),
      deliveries: new Map([[RUN_ID, null]]),
      page: 1,
    }).body;
    const detail = renderRun({
      runId: RUN_ID,
      summary: row,
      manifest: null,
      post: POST,
      delivery: null,
      input: null,
    }).body;

    for (const html of [list, detail]) {
      expect(html).toContain("Slack and webhook delivery not recorded for this run.");
      expect(html).not.toContain("not sent");
    }
    expect(deliveryReceiptWords(null)).toEqual(["Slack and webhook delivery not recorded for this run."]);
  });
});

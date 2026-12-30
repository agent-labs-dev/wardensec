import { describe, expect, it } from "vitest";
import { RunDeliveryRecord } from "../../model/run-delivery.js";
import { deliveryReceiptWords, failedDeliveryWords } from "./run-delivery.js";

const at = "2026-10-05T06:00:00Z";
const channel = (channel_id: string, outcome: string, counts?: Record<string, number>) => ({
  channel_id,
  kind: "slack",
  outcome,
  at,
  ...(counts === undefined ? {} : { counts: { sent: 0, skipped: 0, refused: 0, failed: 0, ...counts } }),
});
const sink = (target_id: string, outcome: string, more: Record<string, unknown> = {}) => ({
  target_id,
  sink: "files",
  format: "csv",
  outcome,
  sent: 0,
  refused: 0,
  unconfirmed: 0,
  skipped: 0,
  ...more,
});
const record = (channels: unknown[], exports: unknown[] = []) =>
  RunDeliveryRecord.parse({
    v: 1,
    run_id: "01MAKFFZG0YNK4HB1551MR1JR4",
    instance_id: "wardensec",
    at,
    channels,
    exports,
  });

describe("a run's delivery on the Runs list", () => {
  it("says nothing when everything arrived or nothing was due", () => {
    expect(failedDeliveryWords(undefined)).toEqual([]);
    expect(
      failedDeliveryWords(
        record(
          [channel("C-1", "sent"), channel("C-2", "sent", { sent: 3 })],
          [
            sink("x-01", "sent", { sent: 4 }),
            sink("x-02", "skipped", { reason: "empty" }),
            sink("x-03", "skipped", { reason: "content" }),
          ],
        ),
      ),
    ).toEqual([]);
  });

  it("names every channel and export that did not arrive, a skipped one included", () => {
    const r = record(
      [
        channel("C-1", "sent"),
        channel("C-2", "failed"),
        channel("C-3", "refused"),
        channel("C-4", "skipped"),
        channel("C-5", "sent", { sent: 2, skipped: 1 }),
      ],
      [
        sink("x-01", "sent", { sent: 4 }),
        sink("x-02", "partial", { sent: 1, refused: 2, reason: "delivery" }),
        sink("x-03", "skipped", { skipped: 5, reason: "deadline" }),
      ],
    );
    const said = failedDeliveryWords(r).join("\n");
    for (const id of ["C-2", "C-3", "C-4", "C-5", "x-02", "x-03"]) expect(said).toContain(id);
    for (const id of ["C-1:", "x-01"]) expect(said).not.toContain(id);
    // The run's own page still holds all of it.
    expect(deliveryReceiptWords(r)).toHaveLength(8);
  });

  it("says when there is no record, so silence always means that everything arrived", () => {
    expect(failedDeliveryWords(null)).toEqual(["Slack and webhook delivery not recorded for this run."]);
  });

  it("says when the record itself could not be read", () => {
    expect(failedDeliveryWords("unreadable").join("")).toContain("could not be read");
  });
});

import { describe, expect, it } from "vitest";
import { ReceiptTally, serialiseReceipt } from "../../lane/receipt.js";
import { CASE_RECORD_AGE_MS, readCaseLane } from "./case-freshness.js";

const NOW = Date.parse("2026-10-22T12:00:00Z");

function cycle(ended: number, persist = 0) {
  const start = ended - 30_000;
  const id = `${new Date(start).toISOString().slice(0, 19).replace(/[-:]/g, "")}Z-00000000`;
  return serialiseReceipt(new ReceiptTally(id, start).finish(ended, { receive: 0, persist, delete: 0, fetch: 0 }));
}

describe("case reader receipts", () => {
  it("uses an old cycle's actual end time, even with a newer future receipt", async () => {
    const ended = NOW - CASE_RECORD_AGE_MS;
    const laneHealth = async () => ({ now_ms: NOW, latency: [], receipts: [cycle(NOW + 1000), cycle(ended)] });
    const read = await readCaseLane({ laneHealth }, NOW);
    expect(read.kind).toBe("stalled");
    if (read.kind === "stalled") expect(Date.parse(read.at)).toBe(ended);
  });

  it("uses the newest incomplete cycle over an earlier successful one", async () => {
    const laneHealth = async () => ({ now_ms: NOW, latency: [], receipts: [cycle(NOW - 30_000), cycle(NOW, 1)] });
    expect((await readCaseLane({ laneHealth }, NOW)).kind).toBe("behind");
    expect(await readCaseLane({}, NOW)).toEqual({ kind: "unread" });
  });
});

it("leaves the newest case receipt unknown on an incomplete listing", async () => {
  const warning = "The second page of reader receipts could not be read.";
  const laneHealth = async () => ({
    now_ms: NOW,
    receipts: [cycle(NOW - CASE_RECORD_AGE_MS)],
    latency: [],
    receiptsIncomplete: true,
    warnings: [warning],
  });
  expect(await readCaseLane({ laneHealth }, NOW)).toEqual({ kind: "unread", warning });
});

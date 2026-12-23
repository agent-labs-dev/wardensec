import { describe, expect, it } from "vitest";
import { ANCHOR_MAX_ROUND_TRIP_MS } from "../time/trusted.js";
import { trustedLedgerBounds } from "./ledger-time.js";

describe("the applier ledger clock", () => {
  const expiry = Date.parse("2026-11-28T12:00:00Z");
  const account = "111122223333";
  const clock = { wall: () => expiry - 60_000, mono: () => 0 };

  it("reaches the later trusted expiry bound even with a slow wall clock", async () => {
    const bounds = (date: number) =>
      trustedLedgerBounds(() => Promise.resolve({ account, date: new Date(date) }), account, clock);
    expect((await bounds(expiry - 2_000)).late).toBeLessThan(expiry);
    expect(await bounds(expiry)).toMatchObject({ early: expiry - 60_000, late: expiry + 1_000 });
  });

  it("refuses a service response too slow to anchor a write", async () => {
    let mono = 0;
    await expect(
      trustedLedgerBounds(
        () => {
          mono += ANCHOR_MAX_ROUND_TRIP_MS + 1;
          return Promise.resolve({ account, date: new Date(expiry) });
        },
        account,
        { ...clock, mono: () => mono },
      ),
    ).rejects.toThrow("no usable AWS anchor");
  });
});

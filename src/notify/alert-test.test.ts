import { describe, expect, it, vi } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { alertTests, publishAlertTest, SEND_WINDOW_MS } from "./alert-test.js";

describe("signed alert publishing", () => {
  it("accepts one publish for a signed request and keeps an uncertain publish from being replayed", async () => {
    const ledger = new Ledger();
    const keeper = keeperId(1);
    const key = newKey(keeper);
    ledger.genesis([key]);
    ledger.put("witness.test", keeper, { route: "notice" }, { key });
    ledger.put("witness.test", keeper, { route: "pager" }, { key });
    const state = fold(ledger.input(), ledger.now());
    const [notice] = alertTests(state, "notice");
    const [pager] = alertTests(state, "pager");
    if (notice === undefined || pager === undefined) throw new Error("signed requests missing");
    expect(notice).toMatchObject({ status: "applied", alert_test: "notice", lock_s: 0 });
    const accepted = new Map<string, number>();
    const claimed = new Set<string>();
    const publish = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
    const publisher = {
      now: () => ledger.t,
      acceptedAt: (hash: string) => Promise.resolve(accepted.get(hash) ?? null),
      confirmedRoute: () => Promise.resolve(true),
      claim: (hash: string) => {
        if (claimed.has(hash)) return Promise.resolve(false);
        claimed.add(hash);
        return Promise.resolve(true);
      },
      publish,
      accept: (hash: string, at: number) => {
        accepted.set(hash, at);
        return Promise.resolve();
      },
    };
    await Promise.all([publishAlertTest(notice, publisher), publishAlertTest(notice, publisher)]);
    expect(await publishAlertTest(notice, publisher)).toBe(ledger.t);
    expect(publish).toHaveBeenCalledTimes(1);
    expect(await publishAlertTest(pager, { ...publisher, confirmedRoute: () => Promise.resolve(false) })).toBeNull();
    expect(claimed.has(pager.body_sha256)).toBe(false);
    publish.mockRejectedValueOnce(new Error("provider response lost"));
    await expect(publishAlertTest(pager, publisher)).rejects.toThrow("provider response lost");
    expect(await publishAlertTest(pager, publisher)).toBeNull();
    expect(accepted.has(pager.body_sha256)).toBe(false);
    expect(publish).toHaveBeenCalledTimes(2);
  });
  it("sends a request from the next hourly run and never a request older than its window", async () => {
    const ledger = new Ledger();
    const keeper = keeperId(1);
    const key = newKey(keeper);
    ledger.genesis([key]);
    ledger.put("witness.test", keeper, { route: "notice" }, { key });
    const [test] = alertTests(fold(ledger.input(), ledger.now()), "notice");
    if (test === undefined) throw new Error("signed request missing");
    const signed = test.effective_at ?? test.lm;
    const publisher = (at: number) => ({
      now: () => at,
      acceptedAt: () => Promise.resolve(null),
      confirmedRoute: () => Promise.resolve(true),
      claim: () => Promise.resolve(true),
      publish: () => Promise.resolve(),
      accept: () => Promise.resolve(),
    });
    expect(await publishAlertTest(test, publisher(signed + 70 * 60_000))).toBe(signed + 70 * 60_000);
    expect(await publishAlertTest(test, publisher(signed + SEND_WINDOW_MS))).toBeNull();
  });
});

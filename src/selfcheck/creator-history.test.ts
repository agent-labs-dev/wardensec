import { expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { readCreatorHistoryStatus } from "../defend/creation-history-status.js";
import { generationKey, HOUR_MS, pointerKey, sliceCount, windowOf } from "../rules/clauses/creation-history.js";
import { historyHash } from "../rules/clauses/creation-history-record.js";

const account = "000000000000";
const attempt = "00000000-0000-4000-8000-000000000000";
const now = Date.parse("2026-11-19T12:00:00Z");

it.each([
  ["loading", undefined],
  ["stale", "stale"],
  ["disagrees", "disagrees"],
  ["failed", "failed"],
  ["ready", undefined],
] as const)("reports %s from the stored pointer and generation", async (mode, reason) => {
  const started = mode === "stale" ? now - 7 * HOUR_MS : now;
  const { start, end } = windowOf(started);
  const text = canon({
    account,
    number: 1,
    attempt,
    start,
    end,
    started,
    finished: now,
    slices: Array.from({ length: sliceCount(start, end) }, () => "b".repeat(64)),
    days: mode === "disagrees" ? { [start]: 0 } : {},
    disagrees: mode === "disagrees",
    seen: {},
  });
  const get = async (k: string) =>
    k === generationKey(account, 1, attempt)
      ? text
      : k === pointerKey(account) && mode !== "loading"
        ? canon({
            current: { number: 1, attempt, sha256: historyHash(text) },
            build: null,
            lease: 0,
            retry: 0,
            failures: mode === "failed" ? 3 : 0,
            failure: mode === "failed" ? "throttled" : null,
          })
        : null;
  const status = await readCreatorHistoryStatus(get, account, now, now - 1);
  expect(status.state).toBe(reason === undefined ? mode : "gap");
  expect(status.reason).toBe(reason);
  expect(status.missingDays).toEqual(mode === "disagrees" ? [start] : []);
});

it("rejects unreadable or hash-mismatched history", async () => {
  const status = await readCreatorHistoryStatus(async () => "invalid", account, now, null);
  expect(status.state).toBe("unavailable");
});

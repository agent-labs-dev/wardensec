import { expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { DAY_MS, dayStart, generationKey, HOUR_MS, pointerKey, sliceCount, windowOf } from "./creation-history.js";
import { historyBinding, judgeCreationHistory, verifyHistoryEvidence } from "./creation-history-evidence.js";
import { type Generation, historyHash } from "./creation-history-record.js";
import { h32 } from "./creator-digest.js";

const account = "000000000000";
const attempt = "00000000-0000-4000-8000-000000000000";
const principal = "arn:aws:iam::000000000000:user/example";
const at = Date.parse("2026-11-19T12:00:00Z");
const trigger = { trigger_sha256: "a".repeat(64), creator: h32(principal), trigger_at: at };
const query = { account, ...trigger, scopeSince: at - 2 * HOUR_MS };
const defaultWindow = windowOf(at);
const seenAt = (first: number) => ({ [trigger.creator]: [first, dayStart(first)] as const });

function generation(started = at, extra: Partial<Generation> = {}) {
  const window = windowOf(started);
  return {
    account,
    ...window,
    number: 1,
    started,
    finished: started,
    attempt,
    slices: Array.from({ length: sliceCount(window.start, window.end) }, () => "f".repeat(64)),
    seen: {},
    days: {},
    disagrees: false,
    ...extra,
  };
}

function fixture(g: Generation | null) {
  const text = g === null ? null : canon(g as never);
  const ref = text === null ? null : { number: 1, attempt, sha256: historyHash(text) };
  const get = vi.fn(async (key: string) =>
    key === pointerKey(account)
      ? canon({ current: ref, build: null, lease: 0, retry: 0, failures: 0, failure: null })
      : key === generationKey(account, 1, attempt)
        ? text
        : null,
  );
  return { ref, get };
}

it.each([
  ["no_generation", null],
  ["stale", generation(at + 1)],
  ["scope", generation(query.scopeSince)],
  ["disagrees", generation(at, { days: { [defaultWindow.start]: 0 }, disagrees: true })],
  ["seen", generation(at, { seen: seenAt(at - DAY_MS - 1) })],
  [null, generation(at, { seen: seenAt(at - DAY_MS) })],
  [null, generation(at, { seen: seenAt(at - 10 * HOUR_MS) })],
  [null, generation()],
] as const)("returns %s as the first failing condition", async (reason, g) => {
  const { ref, get } = fixture(g);
  expect(await judgeCreationHistory(get, query)).toEqual({ account, ...trigger, generation: ref, reason });
  expect(get.mock.calls.flat()).toEqual(
    g === null ? [pointerKey(account)] : [pointerKey(account), generationKey(account, 1, attempt)],
  );
});

it("uses the first read to hold stale history even after a recent finish", async () => {
  const { get } = fixture(generation(at - 6 * HOUR_MS - 1, { finished: at }));
  expect((await judgeCreationHistory(get, query)).reason).toBe("stale");
});

it("replays only a present generation with the cited account and hash", async () => {
  const { get, ref } = fixture(generation());
  if (ref === null) throw new Error("missing fixture");
  const h = { account, ...trigger, generation: ref, reason: null };
  await expect(
    verifyHistoryEvidence(get, account, h, h.trigger_sha256, historyBinding(h), query.scopeSince),
  ).resolves.toBeUndefined();
  await expect(
    verifyHistoryEvidence(get, "000000000001", h, h.trigger_sha256, historyBinding(h), query.scopeSince),
  ).rejects.toThrow("another account");
  for (const generation of [
    { ...ref, sha256: "a".repeat(64) },
    { ...ref, number: 2 },
  ]) {
    const changed = { ...h, generation };
    await expect(
      verifyHistoryEvidence(get, account, changed, h.trigger_sha256, historyBinding(h), query.scopeSince),
    ).rejects.toThrow("not bound");
    await expect(
      verifyHistoryEvidence(get, account, changed, h.trigger_sha256, historyBinding(changed), query.scopeSince),
    ).rejects.toThrow("unavailable");
  }
});

it("uses a fresh generation whose window ended over two hours ago", async () => {
  const { get } = fixture(generation(at - 3 * HOUR_MS));
  const verdict = await judgeCreationHistory(get, { ...query, scopeSince: at - 5 * HOUR_MS });
  expect(verdict.reason).toBeNull();
});

it("keeps the pointer's reference when the cited generation is unreadable", async () => {
  const { get, ref } = fixture(generation());
  const verdict = await judgeCreationHistory(
    (key) => (key === pointerKey(account) ? get(key) : Promise.resolve(null)),
    query,
  );
  expect(verdict).toEqual({ account, ...trigger, generation: ref, reason: "unreadable" });
});

it.each([null, at, at + 1])("holds when continuous signed scope cannot be established (%s)", async (scopeSince) => {
  const { get } = fixture(generation());
  expect((await judgeCreationHistory(get, { ...query, scopeSince })).reason).toBe("scope");
});

it("holds when the trigger's caller is unknown", async () => {
  const { get } = fixture(generation());
  expect((await judgeCreationHistory(get, { ...query, creator: null })).reason).toBe("caller_unknown");
});

it("recomputes the cutoff on the cited generation even when the evidence claims a pass", async () => {
  const { get, ref } = fixture(generation(at, { seen: seenAt(at - DAY_MS - 1) }));
  const h = { account, ...trigger, generation: ref, reason: null };
  await expect(
    verifyHistoryEvidence(get, account, h, h.trigger_sha256, historyBinding(h), query.scopeSince),
  ).rejects.toThrow("no longer allows");
});

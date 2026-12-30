import { AsyncLocalStorage, createHook } from "node:async_hooks";
import { expect, it, vi } from "vitest";
import type { RunLedgerRecord } from "../model/ledger.js";
import { GENESIS_CHAIN_HASH } from "../model/manifest.js";
import type { RunId, Sha256Hex } from "../model/primitives.js";
import { ulid } from "../run/lifecycle.js";
import { ledgerFor } from "../state/__fixtures__/fakes.js";
import { DAY, iso, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { foldEvidence } from "./evidence.js";
import { OBSERVATION_STEPS, ObservationDeadline, readBeforeDeadline, readRunFactsJoined } from "./read-deadline.js";
import { NO_RUN_FACTS, RUN_FACTS_PAGE_SIZE, type RunLedgerPort } from "./run-facts.js";

it.each(OBSERVATION_STEPS)("refuses at the deadline and names a stalled %s", async (stalled) => {
  vi.useFakeTimers();
  try {
    const started = new Set<string>();
    let observed: AbortSignal | undefined;
    let reported: unknown;
    const reply = readBeforeDeadline(100, async (scope) => {
      for (const name of OBSERVATION_STEPS) {
        await scope.step(name, async (signal) => {
          observed ??= signal;
          expect(signal).toBe(observed);
          started.add(name);
          try {
            if (name === stalled) await new Promise<never>(() => undefined);
          } finally {
            started.delete(name);
          }
        });
      }
      return "verified";
    }).catch((error: unknown) => {
      reported = error;
      return error;
    });
    await vi.advanceTimersByTimeAsync(99);
    expect(observed?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(observed?.aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(249);
    expect(reported).toBeUndefined();
    await vi.advanceTimersByTimeAsync(1);
    expect(await reply).toBeInstanceOf(ObservationDeadline);
    expect(reported).toMatchObject({ unsettled: [...started] });
    expect([...started]).toEqual([stalled]);
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.useRealTimers();
  }
});

it("joins every started step and forbids follow-up work after cancellation", async () => {
  vi.useFakeTimers();
  try {
    const pending = new Set<string>();
    const followUp = vi.fn();
    const read = readBeforeDeadline(100, (scope) => {
      const jobs = (["ledger page", "response body"] as const).map((name) =>
        scope.step(name, async (signal) => {
          pending.add(name);
          await new Promise<void>((resolve) => {
            signal.addEventListener("abort", () => setTimeout(resolve, name === "ledger page" ? 20 : 35), {
              once: true,
            });
          });
          pending.delete(name);
          return scope.step("object request", followUp);
        }),
      );
      // An early rejection here could otherwise return while a sibling is still cleaning up.
      return Promise.all(jobs);
    }).catch((error: unknown) => error);
    await vi.advanceTimersByTimeAsync(100);
    expect(pending.size).toBe(2);
    await vi.advanceTimersByTimeAsync(20);
    expect([...pending]).toEqual(["response body"]);
    await vi.advanceTimersByTimeAsync(15);
    expect(await read).toMatchObject({ unsettled: [] });
    expect([...pending]).toEqual([]);
    expect(followUp).not.toHaveBeenCalled();
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.useRealTimers();
  }
});

it.each(["success", "refusal", "deadline", "early abort", "thrown error"] as const)(
  "leaves no observation timers after %s",
  async (outcome) => {
    vi.useFakeTimers();
    try {
      const tooLate = vi.fn();
      const error = new Error("fixture failed");
      const read = readBeforeDeadline(100, async (scope) => {
        const cancelRead = scope.timer(tooLate, 10_000);
        scope.timer(tooLate, 5_000);
        try {
          if (outcome === "success") return "verified";
          if (outcome === "refusal") return null;
          if (outcome === "thrown error") throw error;
          if (outcome === "early abort") {
            scope.timer(() => {
              scope.cancel();
              scope.timer(tooLate, 1);
            }, 10);
          }
          return await scope.step("ledger page", () => new Promise<never>(() => undefined));
        } finally {
          cancelRead();
        }
      }).catch((cause: unknown) => cause);

      await vi.advanceTimersByTimeAsync(outcome === "deadline" ? 350 : outcome === "early abort" ? 260 : 0);
      const result = await read;
      if (outcome === "success") expect(result).toBe("verified");
      else if (outcome === "refusal") expect(result).toBeNull();
      else if (outcome === "thrown error") expect(result).toBe(error);
      else expect(result).toMatchObject({ unsettled: ["ledger page"] });
      expect(vi.getTimerCount()).toBe(0);
      expect(tooLate).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  },
);

it("leaves no live timer handle when a stalled history read is canceled early", async () => {
  const context = new AsyncLocalStorage<boolean>();
  const live = new Set<number>();
  const created = new Set<number>();
  const hook = createHook({
    init(id, kind) {
      if (kind === "Timeout" && context.getStore()) {
        live.add(id);
        created.add(id);
      }
    },
    destroy(id) {
      live.delete(id);
    },
  }).enable();
  try {
    const observation = context.run(true, () =>
      readBeforeDeadline(20_000, (scope) => {
        scope.timer(scope.cancel, 5);
        return readRunFactsJoined(
          () => ({
            streams: () => new Promise<never>(() => undefined),
            first: () => Promise.reject(new Error("no stream returned")),
          }),
          "fixture",
          scope,
        );
      }),
    );
    await expect(observation).rejects.toMatchObject({ unsettled: ["run stream page"] });
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(created.size).toBe(4); // Overall deadline, early abort, history cutoff and settlement grace.
    expect([...live]).toEqual([]);
  } finally {
    hook.disable();
  }
});

it("takes a run history that proves no first week as an answer, and a failed call as an error", async () => {
  const day = Date.UTC(2026, 9, 1);
  const id = (i: number) => ulid(day + i * DAY) as RunId;
  const first = ledgerFor(id(0), GENESIS_CHAIN_HASH as Sha256Hex, { state: "PARTIAL" });
  const second = ledgerFor(id(1), first.chain_hash, { state: "COMPLETE" });
  const read = (held: readonly RunLedgerRecord[], empty = 0, denied = false) => {
    const names = [...held.map((r) => r.run_id), ...Array.from({ length: empty }, (_, i) => id(2 + i))];
    const log = (): RunLedgerPort => ({
      streams: (_prefix, token) => {
        const to = Number(token ?? 0) + RUN_FACTS_PAGE_SIZE;
        return Promise.resolve({
          names: names.slice(to - RUN_FACTS_PAGE_SIZE, to).map((n) => `fixture/${n}`),
          next: to < names.length ? String(to) : null,
        });
      },
      first: (stream) => {
        if (denied) return Promise.reject(new Error("denied"));
        const record = held.find((r) => stream === `fixture/${r.run_id}`);
        return Promise.resolve(record === undefined ? null : { message: JSON.stringify(record), ingested_at: day });
      },
    });
    return readBeforeDeadline(20_000, (scope) => readRunFactsJoined(log, "fixture", scope));
  };
  expect((await read([first, second], 3)).first_complete_ms).toBe(day);
  expect(await read([second], 3)).toEqual(NO_RUN_FACTS);
  expect(await read([first], 4 * RUN_FACTS_PAGE_SIZE)).toEqual(NO_RUN_FACTS);
  await expect(read([first, second], 0, true)).rejects.toThrow("denied");
});

it("invokes the deadline check inside walkOne and aborts a fold mid-walk when the deadline fires", () => {
  const L = new Ledger();
  const k1 = keeperId(1);
  const key = newKey(k1);
  L.genesis([key]);
  L.put(
    "keeper.invite",
    k1,
    { person: { keeper_id: keeperId(2), email_hmac: "b".repeat(64), display: "CD" }, expires: iso(L.t + 6 * DAY) },
    { key },
  );
  L.put(
    "keeper.invite",
    k1,
    { person: { keeper_id: keeperId(3), email_hmac: "c".repeat(64), display: "EF" }, expires: iso(L.t + 6 * DAY) },
    { key },
  );
  let checks = 0;
  foldEvidence(L.input(), L.now(), [], undefined, undefined, {
    check: () => {
      checks += 1;
    },
  });
  expect(checks).toBeGreaterThanOrEqual(2);

  let seen = 0;
  expect(() =>
    foldEvidence(L.input(), L.now(), [], undefined, undefined, {
      check: () => {
        seen += 1;
        if (seen === 2) throw new Error("fold deadline reached");
      },
    }),
  ).toThrow("fold deadline reached");
  expect(seen).toBe(2);
});

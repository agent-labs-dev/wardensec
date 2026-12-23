import type { RunFacts } from "./kernel/caps.js";
import { RUN_FACTS_DEADLINE_MS, RUN_FACTS_PAGES, type RunLedgerPort, readRunFacts } from "./run-facts.js";

const SETTLEMENT_GRACE_MS = 250;

export const OBSERVATION_STEPS = [
  "credentials",
  "client construction",
  "identity request",
  "ledger page",
  "release page",
  "run stream page",
  "run event page",
  "object request",
  "response body",
  "observation cleanup",
] as const;

export type ObservationStep = (typeof OBSERVATION_STEPS)[number];

export interface ObservationScope {
  readonly signal: AbortSignal;
  check(): void;
  cancel(): void;
  timer(work: () => void, ms: number): () => void;
  step<T>(name: ObservationStep, work: (signal: AbortSignal) => T | Promise<T>): Promise<T>;
  join<T>(name: ObservationStep, work: (signal: AbortSignal) => T | Promise<T>): Promise<T>;
}

export class ObservationDeadline extends Error {
  constructor(readonly unsettled: readonly ObservationStep[]) {
    super(
      unsettled.length === 0
        ? "The record check timed out. Check access and try again."
        : `The record check timed out. Still pending: ${unsettled.join(", ")}. Check access and try again.`,
    );
  }
}

/** One owner cancels the entire observation and gives started work a fixed interval to settle. */
export async function readBeforeDeadline<T>(ms: number, read: (scope: ObservationScope) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  const signal = controller.signal;
  const until = performance.now() + ms;
  const active = new Map<symbol, { name: ObservationStep; settled: Promise<void> }>();
  const timers = new Set<ReturnType<typeof setTimeout>>();
  const clearTimers = () => {
    for (const timer of timers) clearTimeout(timer);
    timers.clear();
  };
  const schedule = (work: () => void, delay: number) => {
    const timer = setTimeout(() => {
      timers.delete(timer);
      work();
    }, delay);
    timers.add(timer);
    return () => {
      clearTimeout(timer);
      timers.delete(timer);
    };
  };
  const cancel = () => {
    if (signal.aborted) return;
    clearTimers();
    controller.abort();
  };
  schedule(cancel, ms);
  const check = () => {
    if (performance.now() >= until) cancel();
    signal.throwIfAborted();
  };
  const join: ObservationScope["join"] = (name, work) => {
    const token = Symbol();
    const promise = Promise.resolve()
      .then(() => work(signal))
      .finally(() => {
        active.delete(token);
      });
    active.set(token, {
      name,
      settled: promise.then(
        () => undefined,
        () => undefined,
      ),
    });
    return promise;
  };
  const scope: ObservationScope = {
    signal,
    check,
    cancel,
    timer: (work, delay) => (signal.aborted ? () => undefined : schedule(work, delay)),
    join,
    step: (name, work) =>
      join(name, (signal) => {
        check();
        return work(signal);
      }),
  };

  const aborted = new Promise<"aborted">((resolve) => {
    signal.addEventListener("abort", () => resolve("aborted"), { once: true });
  });
  const work = Promise.resolve().then(() => {
    check();
    return read(scope);
  });
  // Attach both handlers before racing so late completion cannot reject unobserved.
  const result = work.then(
    (value) => ({ ok: true, value }) as const,
    (error: unknown) => ({ ok: false, error }) as const,
  );
  try {
    const first = await Promise.race([result, aborted]);
    if (performance.now() >= until) cancel();
    if (first !== "aborted" && !signal.aborted && active.size === 0) {
      if (first.ok) return first.value;
      throw first.error;
    }
    cancel();
    const joinAll = async () => {
      await result;
      while (active.size) await Promise.all([...active.values()].map(({ settled }) => settled));
      return true as const;
    };
    const settled = await Promise.race([
      joinAll(),
      new Promise<false>((resolve) => {
        schedule(() => resolve(false), SETTLEMENT_GRACE_MS);
      }),
    ]);
    const pending = [...new Set([...active.values()].map(({ name }) => name))].sort();
    if (!settled && pending.length === 0) pending.push("observation cleanup");
    throw new ObservationDeadline(pending);
  } finally {
    cancel();
    clearTimers();
  }
}

/** Keep the run-history cutoff, but abort the owning observation with the same signal. */
export async function readRunFactsJoined(
  port: (signal: AbortSignal) => RunLedgerPort,
  instanceId: string,
  scope: ObservationScope,
): Promise<RunFacts> {
  const until = performance.now() + RUN_FACTS_DEADLINE_MS;
  const clearCutoff = scope.timer(scope.cancel, RUN_FACTS_DEADLINE_MS);
  try {
    const scoped = await scope.step("client construction", port);
    const seen = new Set<string>();
    let pages = 0;
    const result = await readRunFacts(
      {
        async streams(prefix, token) {
          const page = await scope.step("run stream page", () => scoped.streams(prefix, token));
          scope.check();
          pages++;
          if (page.next !== null && (seen.has(page.next) || page.next === token || pages === RUN_FACTS_PAGES))
            throw new Error("run history listing was incomplete");
          if (page.next !== null) seen.add(page.next);
          return page;
        },
        first(stream) {
          return scope.step("run event page", () => scoped.first(stream));
        },
      },
      instanceId,
    );
    if (performance.now() >= until) scope.cancel();
    scope.check();
    return result;
  } finally {
    clearCutoff();
  }
}

/** Empty pages can still advance. A repeated forward token is the service's end marker. */
export async function firstPublicationEvent<T>(
  read: (token: string | null) => Promise<{ event: T | null; next: string | null }>,
  signal: AbortSignal,
): Promise<T | null> {
  const seen = new Set<string>();
  let token: string | null = null;
  for (let page = 0; page < RUN_FACTS_PAGES; page++) {
    signal.throwIfAborted();
    const { event, next } = await read(token);
    signal.throwIfAborted();
    if (event !== null) return event;
    if (next === null || next === "" || next === token) return null;
    if (seen.has(next)) throw new Error("run event listing repeated a page");
    seen.add(next);
    token = next;
  }
  throw new Error("run event listing was incomplete");
}

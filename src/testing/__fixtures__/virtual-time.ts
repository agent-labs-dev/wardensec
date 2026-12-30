import { vi } from "vitest";

/** Pair with `vi.useRealTimers()` in a finally. */
export const useVirtualTime = () => vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance", "Date"] });

// Jumps to the next timer once every step that needs none has run, so a delay and its deadline fire in order on any
// machine. Only for work without real I/O, which the clock would overtake.
export async function advanceUntilSettled<T>(work: Promise<T>): Promise<T> {
  let done = false;
  const settled = work.finally(() => {
    done = true;
  });
  settled.catch(() => undefined);
  while (!done) {
    for (let i = 0; i < 20 && !done; i += 1) await new Promise((resolve) => setImmediate(resolve));
    if (!done) await vi.advanceTimersToNextTimerAsync();
  }
  return await settled;
}

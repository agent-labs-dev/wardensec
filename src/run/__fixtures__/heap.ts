import { getHeapStatistics } from "node:v8";

// Test-only heap measurement. A sampled heap includes whatever garbage the collector has not reached yet, so two
// runs of the same code read differently; the heap left after a full collection is what the code still holds, and
// that is deterministic for a given input. vitest.config.ts starts its workers with --expose-gc for this.

export function fullGc(): void {
  const gc = (globalThis as { gc?: () => void }).gc;
  if (gc === undefined) throw new Error("no exposed collector: run under vitest.config.ts (execArgv --expose-gc)");
  gc();
}

// Bytes still reachable after a full collection: a HeapSampler (run/heap.ts) for tests that bound what a step holds.
export function retainedHeapBytes(): number {
  fullGc();
  return getHeapStatistics().used_heap_size;
}

// The same, once the current job has ended. V8 holds some values a finished async call produced until the microtask
// queue drains (a resolved promise's value among them), so a sample taken in the same job as the call that dropped
// them still counts them.
export async function settledHeapBytes(): Promise<number> {
  await new Promise((resolve) => setImmediate(resolve));
  return retainedHeapBytes();
}

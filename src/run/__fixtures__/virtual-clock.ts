import { AbortedError, type Clock } from "../../aws/ratelimit.js";
import { inflatesInFlight } from "../../state/inflate.js";

// Turns of the event loop in which promise work that waits on no timer comes to rest.
const REST_TURNS = 8;

// A discrete-event clock for code that sleeps while other code works. Every sleep registers a timer; `drive` lets the
// promises run until all of them wait on a timer, then moves time to the earliest one and wakes it. Work is modelled as
// a sleep of its duration, so a 40-minute sweep and the ticks inside it run in milliseconds and in a fixed order.
export class VirtualClock implements Clock {
  private t: number;
  private seq = 0;
  private readonly timers: { at: number; seq: number; wake: () => void }[] = [];

  constructor(startMs: number) {
    this.t = startMs;
  }

  now(): number {
    return this.t;
  }

  sleep(ms: number, signal?: AbortSignal): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      if (signal?.aborted) {
        reject(new AbortedError());
        return;
      }
      const timer = {
        at: this.t + Math.max(0, ms),
        seq: this.seq++,
        wake: () => {
          signal?.removeEventListener("abort", onAbort);
          resolve();
        },
      };
      const onAbort = (): void => {
        const i = this.timers.indexOf(timer);
        if (i >= 0) this.timers.splice(i, 1);
        reject(new AbortedError());
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      this.timers.push(timer);
    });
  }

  // A stretch of synchronous work: time moves and nothing else runs, as when a rules step holds the event loop.
  block(ms: number): void {
    this.t += ms;
  }

  get pending(): number {
    return this.timers.length;
  }

  async drive<T>(work: Promise<T>): Promise<T> {
    let settled = false;
    work.then(
      () => {
        settled = true;
      },
      () => {
        settled = true;
      },
    );
    for (let guard = 0; guard < 100_000; guard++) {
      for (let turn = 0; turn < REST_TURNS && !settled; turn++) {
        await new Promise<void>((r) => setImmediate(r));
        // An inflate ends on a pool thread after any number of turns, and what it wakes then needs its own to rest.
        for (let busy = inflatesInFlight(); busy !== null; busy = inflatesInFlight()) {
          await busy;
          turn = -1;
        }
      }
      if (settled) return work;
      this.timers.sort((a, b) => a.at - b.at || a.seq - b.seq);
      const next = this.timers.shift();
      if (next === undefined) throw new Error("virtual clock: the work waits on nothing a timer can wake");
      this.t = Math.max(this.t, next.at);
      next.wake();
    }
    throw new Error("virtual clock: the work did not settle");
  }
}

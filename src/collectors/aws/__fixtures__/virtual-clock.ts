import type { Clock } from "../clock.js";

// Time that moves only when every task is waiting on it: concurrent sleepers wake in deadline order.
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

  sleep(ms: number): Promise<void> {
    if (ms <= 0) return Promise.resolve();
    return new Promise((wake) => {
      this.timers.push({ at: this.t + ms, seq: this.seq++, wake });
    });
  }

  async drive<T>(work: Promise<T>): Promise<T> {
    let settled = false;
    const done = work.finally(() => {
      settled = true;
    });
    done.catch(() => undefined);
    for (;;) {
      for (let i = 0; i < 8; i += 1) await new Promise((r) => setImmediate(r));
      if (settled) return await done;
      this.timers.sort((a, b) => a.at - b.at || a.seq - b.seq);
      const next = this.timers.shift();
      if (next === undefined) throw new Error("the work waits on nothing the clock can wake");
      this.t = Math.max(this.t, next.at);
      next.wake();
    }
  }
}

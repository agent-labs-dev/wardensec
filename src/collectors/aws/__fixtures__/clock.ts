import type { Clock } from "../clock.js";

// Deterministic clock: sleep advances time instead of waiting, and every wait is recorded.
export class FakeClock implements Clock {
  readonly sleeps: number[] = [];
  private t: number;

  constructor(startMs = Date.parse("2026-09-08T06:00:00Z")) {
    this.t = startMs;
  }

  now(): number {
    return this.t;
  }

  advance(ms: number): void {
    this.t += ms;
  }

  sleep(ms: number): Promise<void> {
    this.sleeps.push(ms);
    this.t += ms;
    return Promise.resolve();
  }

  get totalSlept(): number {
    return this.sleeps.reduce((a, b) => a + b, 0);
  }
}

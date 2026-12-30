import { AbortedError } from "../model/aborted.js";
import type { AccountId, Region } from "../model/primitives.js";

export { AbortedError };

// Throughput limits: region concurrency <=4 per account for every collector but the events reads, <=25k API calls per
// account, `cloudtrail-events` <=2 rps per (account, region).

// LookupEvents is paced per (account, region); the pod's bound is what four per account reached on 64 accounts.
export const EVENTS_REGION_CONCURRENCY = 20;
export const EVENTS_POD_CONCURRENCY = 256;

export interface Clock {
  now(): number;
  sleep(ms: number, signal?: AbortSignal): Promise<void>;
}

export const systemClock: Clock = {
  now: () => Date.now(),
  sleep: (ms, signal) =>
    new Promise<void>((resolve, reject) => {
      if (signal?.aborted) {
        reject(new AbortedError());
        return;
      }
      const onAbort = (): void => {
        clearTimeout(timer);
        reject(new AbortedError());
      };
      const timer = setTimeout(() => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      }, ms);
      signal?.addEventListener("abort", onAbort, { once: true });
    }),
};

export class TokenBucket {
  private tokens: number;
  private last: number;

  constructor(
    readonly ratePerSecond: number,
    readonly burst: number = Math.max(1, Math.ceil(ratePerSecond)),
    private readonly clock: Clock = systemClock,
  ) {
    if (!(ratePerSecond > 0)) throw new RangeError("ratePerSecond must be positive");
    this.tokens = burst;
    this.last = clock.now();
  }

  private refill(): void {
    const now = this.clock.now();
    this.tokens = Math.min(this.burst, this.tokens + ((now - this.last) / 1000) * this.ratePerSecond);
    this.last = now;
  }

  tryTake(): boolean {
    this.refill();
    if (this.tokens < 1) return false;
    this.tokens -= 1;
    return true;
  }

  async take(signal?: AbortSignal): Promise<void> {
    while (!this.tryTake()) {
      const waitMs = Math.max(1, Math.ceil(((1 - this.tokens) / this.ratePerSecond) * 1000));
      await this.clock.sleep(waitMs, signal);
    }
  }

  available(): number {
    this.refill();
    return Math.floor(this.tokens);
  }
}

interface Waiter {
  signal: AbortSignal | undefined;
  grant: () => void;
  abort: () => void;
}

// First come, first served. However many waiters share a signal, the semaphore holds one listener on it, and only while
// one of them waits: Node walks a signal's whole listener list on every add.
export class Semaphore {
  private active = 0;
  private waiters: Waiter[] = [];
  private readonly listening = new Map<AbortSignal, { waiting: number; onAbort: () => void }>();

  constructor(readonly limit: number) {
    if (!Number.isInteger(limit) || limit < 1) throw new RangeError("limit must be a positive integer");
  }

  get inFlight(): number {
    return this.active;
  }

  get waiting(): number {
    return this.waiters.length;
  }

  acquire(signal?: AbortSignal): Promise<() => void> {
    if (signal?.aborted) return Promise.reject(new AbortedError());
    if (this.active < this.limit) {
      this.active += 1;
      return Promise.resolve(this.releaser());
    }
    return new Promise<() => void>((resolve, reject) => {
      this.waiters.push({
        signal,
        grant: () => {
          this.active += 1;
          resolve(this.releaser());
        },
        abort: () => reject(new AbortedError()),
      });
      if (signal !== undefined) this.listen(signal);
    });
  }

  private listen(signal: AbortSignal): void {
    const held = this.listening.get(signal);
    if (held !== undefined) {
      held.waiting += 1;
      return;
    }
    const onAbort = (): void => {
      this.listening.delete(signal);
      const aborted = this.waiters.filter((w) => w.signal === signal);
      this.waiters = this.waiters.filter((w) => w.signal !== signal);
      for (const w of aborted) w.abort();
    };
    this.listening.set(signal, { waiting: 1, onAbort });
    signal.addEventListener("abort", onAbort, { once: true });
  }

  private unlisten(signal: AbortSignal): void {
    const held = this.listening.get(signal);
    if (held === undefined) return;
    held.waiting -= 1;
    if (held.waiting > 0) return;
    this.listening.delete(signal);
    signal.removeEventListener("abort", held.onAbort);
  }

  async run<T>(fn: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    const release = await this.acquire(signal);
    try {
      return await fn();
    } finally {
      release();
    }
  }

  private releaser(): () => void {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.active -= 1;
      const next = this.waiters.shift();
      if (next === undefined) return;
      if (next.signal !== undefined) this.unlisten(next.signal);
      next.grant();
    };
  }
}

// Thrown by the client middleware when an account's call budget is spent; collectors turn it into
// PARTIAL(BudgetExhausted) with `>=N` counts (stage 2).
export class BudgetExhaustedError extends Error {
  readonly code = "BudgetExhausted";
  constructor(
    readonly account: string,
    readonly max: number,
  ) {
    super(`API call budget exhausted for account ${account} (${max} calls)`);
    this.name = "BudgetExhaustedError";
  }
}

export class CallBudget {
  private spent = 0;
  #max: number;

  constructor(max: number) {
    if (!Number.isInteger(max) || max < 1) throw new RangeError("max must be a positive integer");
    this.#max = max;
  }

  get max(): number {
    return this.#max;
  }

  // The signed per-account budget, read at use: a run's budget opened before its fold read the policy takes the signed
  // value; what was already spent stays spent.
  setMax(max: number): void {
    if (!Number.isInteger(max) || max < 1) throw new RangeError("max must be a positive integer");
    this.#max = max;
  }

  get used(): number {
    return this.spent;
  }

  get remaining(): number {
    return Math.max(0, this.max - this.spent);
  }

  get exhausted(): boolean {
    return this.spent >= this.max;
  }

  take(n = 1): boolean {
    if (this.spent + n > this.max) return false;
    this.spent += n;
    return true;
  }
}

export interface RateLimitConfig {
  api_calls_per_account: number;
  region_concurrency: number;
  cloudtrail_events_rps?: number;
}

export const CLOUDTRAIL_EVENTS_RPS = 2;

export class RateLimits {
  private readonly budgets = new Map<AccountId, CallBudget>();
  private readonly slots = new Map<AccountId, Semaphore>();
  private readonly eventSlots = new Map<AccountId, Semaphore>();
  readonly eventsPodSlots = new Semaphore(EVENTS_POD_CONCURRENCY);
  private readonly buckets = new Map<string, TokenBucket>();
  readonly eventsRps: number;
  private config: RateLimitConfig;

  constructor(
    config: RateLimitConfig,
    private readonly clock: Clock = systemClock,
  ) {
    this.config = config;
    this.eventsRps = config.cloudtrail_events_rps ?? CLOUDTRAIL_EVENTS_RPS;
  }

  /** The regions one account reads side by side. */
  get regionConcurrency(): number {
    return this.config.region_concurrency;
  }

  // The signed budgets, read at use: the run builds its limits at boot, before its fold has read the policy, and takes
  // the signed values once it has.
  retune(next: Pick<RateLimitConfig, "api_calls_per_account" | "region_concurrency">): void {
    this.config = { ...this.config, ...next };
    for (const b of this.budgets.values()) b.setMax(next.api_calls_per_account);
    this.slots.clear();
  }

  budget(account: AccountId): CallBudget {
    let b = this.budgets.get(account);
    if (b === undefined) {
      b = new CallBudget(this.config.api_calls_per_account);
      this.budgets.set(account, b);
    }
    return b;
  }

  regionSlots(account: AccountId): Semaphore {
    let s = this.slots.get(account);
    if (s === undefined) {
      s = new Semaphore(this.config.region_concurrency);
      this.slots.set(account, s);
    }
    return s;
  }

  eventsSlots(account: AccountId): Semaphore {
    let s = this.eventSlots.get(account);
    if (s === undefined) {
      s = new Semaphore(EVENTS_REGION_CONCURRENCY);
      this.eventSlots.set(account, s);
    }
    return s;
  }

  // The LookupEvents bucket for one (account, region): 2 rps, burst 2.
  eventsBucket(account: AccountId, region: Region): TokenBucket {
    const key = `${account}/${region}`;
    let b = this.buckets.get(key);
    if (b === undefined) {
      b = new TokenBucket(this.eventsRps, Math.max(1, Math.ceil(this.eventsRps)), this.clock);
      this.buckets.set(key, b);
    }
    return b;
  }

  usage(): ReadonlyMap<AccountId, { used: number; max: number }> {
    return new Map([...this.budgets].map(([a, b]) => [a, { used: b.used, max: b.max }]));
  }
}

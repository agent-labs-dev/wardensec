import type { Clock } from "./clock.js";

// Per-service token buckets.
export interface BucketSpec {
  rate: number;
  burst: number;
}

export const SERVICE_RATES: Readonly<Record<string, BucketSpec>> = {
  iam: { rate: 8, burst: 8 },
  sts: { rate: 5, burst: 5 },
  cloudtrail: { rate: 5, burst: 5 },
  "cloudtrail:lookup": { rate: 2, burst: 2 },
  default: { rate: 5, burst: 5 },
};

export const REWARD_AFTER_SUCCESSES = 20;

// What a bucket has cost the run (.1): milliseconds spent waiting for a token, throttles taken, and throttles that left
// the rate at its floor. Numbers only; the bucket key never leaves the bucket.
export interface BucketCounters {
  waited_ms: number;
  throttles: number;
  min_rate_hits: number;
}

// Told of each wait and each throttle as it happens.
export interface BucketMeter {
  onWait(ms: number): void;
  onThrottle(atFloor: boolean): void;
}

function tell(f: () => void): void {
  try {
    f();
  } catch {
    // Observation never takes a read down.
  }
}

export class TokenBucket {
  private tokens: number;
  private last: number;
  private rate: number;
  private successes = 0;
  private readonly own: BucketCounters = { waited_ms: 0, throttles: 0, min_rate_hits: 0 };
  readonly maxRate: number;
  readonly minRate: number;

  constructor(
    readonly spec: BucketSpec,
    private readonly clock: Clock,
    private readonly meter?: BucketMeter,
  ) {
    this.tokens = spec.burst;
    this.last = clock.now();
    this.rate = spec.rate;
    this.maxRate = spec.rate;
    this.minRate = spec.rate / 8;
  }

  get currentRate(): number {
    return this.rate;
  }

  private refill(): void {
    const now = this.clock.now();
    const elapsed = Math.max(0, now - this.last) / 1000;
    this.tokens = Math.min(this.spec.burst, this.tokens + elapsed * this.rate);
    this.last = now;
  }

  // This bucket's own counters, as a copy.
  get counters(): BucketCounters {
    return { ...this.own };
  }

  async take(signal?: AbortSignal): Promise<void> {
    signal?.throwIfAborted();
    this.refill();
    while (this.tokens < 1) {
      const ms = Math.ceil(((1 - this.tokens) / this.rate) * 1000);
      this.own.waited_ms += ms;
      if (this.meter !== undefined) tell(() => this.meter?.onWait(ms));
      await this.clock.sleep(ms, signal);
      signal?.throwIfAborted();
      this.refill();
    }
    this.tokens -= 1;
  }

  // Adaptive backoff: a throttle halves the rate down to maxRate/8 and drains the burst.
  penalize(): number {
    this.last = this.clock.now();
    this.rate = Math.max(this.minRate, this.rate / 2);
    this.successes = 0;
    this.tokens = 0;
    const atFloor = this.rate <= this.minRate;
    this.own.throttles += 1;
    if (atFloor) this.own.min_rate_hits += 1;
    if (this.meter !== undefined) tell(() => this.meter?.onThrottle(atFloor));
    return this.rate;
  }

  // Twenty clean calls raise the rate by a quarter of itself, never past the configured ceiling.
  reward(): number {
    this.successes += 1;
    if (this.successes >= REWARD_AFTER_SUCCESSES && this.rate < this.maxRate) {
      this.rate = Math.min(this.maxRate, this.rate * 1.25);
      this.successes = 0;
    }
    return this.rate;
  }
}

export class RateLimiters {
  private readonly buckets = new Map<string, TokenBucket>();
  // One tally per spec key, filled by the meters this object hands its buckets.
  private readonly tallies = new Map<string, BucketCounters>();

  constructor(
    private readonly clock: Clock,
    private readonly specs: Readonly<Record<string, BucketSpec>> = SERVICE_RATES,
  ) {}

  // The spec key a bucket key resolves to: its service when that service has a spec, else `default`.
  serviceOf(key: string): string {
    const service = key.split("/")[0] ?? key;
    return Object.hasOwn(this.specs, service) ? service : "default";
  }

  bucket(key: string): TokenBucket {
    const existing = this.buckets.get(key);
    if (existing) return existing;
    const service = this.serviceOf(key);
    const spec = this.specs[service] ?? this.specs.default ?? SERVICE_RATES.default ?? { rate: 5, burst: 5 };
    const bucket = new TokenBucket(spec, this.clock, this.meterFor(service));
    this.buckets.set(key, bucket);
    return bucket;
  }

  private meterFor(service: string): BucketMeter {
    const tally = this.tallies.get(service) ?? { waited_ms: 0, throttles: 0, min_rate_hits: 0 };
    this.tallies.set(service, tally);
    return {
      onWait: (ms) => {
        tally.waited_ms += ms;
      },
      onThrottle: (atFloor) => {
        tally.throttles += 1;
        if (atFloor) tally.min_rate_hits += 1;
      },
    };
  }

  // Current rate per key, for the run summary.
  snapshot(): Record<string, number> {
    const out: Record<string, number> = {};
    for (const [k, b] of this.buckets) out[k] = b.currentRate;
    return out;
  }

  // Waits, throttles and floor hits per spec key, summed over every bucket of that service (.1, `collect.buckets`).
  // Keyed by the spec key, never the bucket key: a bucket key carries an account and a region.
  counters(): Record<string, BucketCounters> {
    const out: Record<string, BucketCounters> = {};
    for (const [service, t] of this.tallies) out[service] = { ...t };
    return out;
  }
}

// Outer retry around the SDK's own adaptive retry (retryMode adaptive, maxAttempts 5): by the time a throttle reaches
// this layer the SDK has given up, so attempts are few and delays long.
export interface RetryPolicy {
  maxAttempts: number;
  baseMs: number;
  capMs: number;
  random?: () => number;
}

export const DEFAULT_RETRY: RetryPolicy = { maxAttempts: 3, baseMs: 500, capMs: 8000 };

// Full jitter: uniform in [0, min(cap, base * 2^attempt)].
export function backoffMs(policy: RetryPolicy, attempt: number): number {
  const ceiling = Math.min(policy.capMs, policy.baseMs * 2 ** Math.max(0, attempt));
  const r = policy.random ?? Math.random;
  return Math.floor(r() * ceiling);
}

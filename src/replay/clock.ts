import type { Rand } from "../testing/rng.js";

// The replay harness's virtual clock and its modelled AWS latencies.

export class VirtualClock {
  #t: number;
  constructor(start: number) {
    this.#t = start;
  }
  now(): number {
    return this.#t;
  }
  advance(ms: number): void {
    if (!Number.isFinite(ms) || ms < 0) throw new RangeError("a virtual clock only moves forward");
    this.#t += ms;
  }
  sleep(ms: number): Promise<void> {
    this.advance(Math.max(0, ms));
    return Promise.resolve();
  }
}

/** A latency: `base` milliseconds plus up to `jitter` more. */
export interface Spread {
  readonly base: number;
  readonly jitter: number;
}

export interface LatencyModel {
  /** Whether these figures are assumptions or a cloud run's measurements. */
  readonly basis: "assumed" | "measured";
  /** AWS delivering the triggering call to the hub lane: CloudTrail's `eventTime` to the SQS `SentTimestamp` (T1 − T0). */
  readonly aws_delivery: Spread;
  /** The lane's queue wake: SentTimestamp to the lane hit (T2 − T1). */
  readonly lane_wake: Spread;
  /** The case built and written (T3 − T2). */
  readonly case_build: Spread;
  /** The plan builder: a base and a cost per actor (T4 − T3). */
  readonly plan_build: Spread & { readonly per_actor: number };
  /** The first of e-mail, webhook and console banner (T5 − T4). */
  readonly notice: Spread;
  /** A keeper reading and signing (T6 − T5): people's time, shown and never promised. */
  readonly keeper_sign: Spread;
  /** A second keeper confirming the held tranche. */
  readonly keeper_confirm: Spread;
  /** One step on the act function: its role assumed, the call made, the intent and the applied entries written. */
  readonly step: Spread;
  /** AWS throttling one call: the chance, and how long the backoff waits. */
  readonly throttle: { readonly p: number; readonly wait: Spread };
  /** CloudTrail showing the writes after the last step (T9 − T8). */
  readonly confirmation: Spread;
}

/** The figures until a cloud run measures them: the order of the amendment's AM2-B 2.4 table, not a reading of AWS. */
export const ASSUMED_LATENCIES: LatencyModel = Object.freeze({
  basis: "assumed",
  aws_delivery: { base: 60_000, jitter: 90_000 },
  lane_wake: { base: 4_000, jitter: 3_000 },
  case_build: { base: 6_000, jitter: 6_000 },
  plan_build: { base: 8_000, jitter: 6_000, per_actor: 400 },
  notice: { base: 5_000, jitter: 8_000 },
  keeper_sign: { base: 90_000, jitter: 180_000 },
  keeper_confirm: { base: 60_000, jitter: 120_000 },
  step: { base: 6_000, jitter: 2_000 },
  throttle: { p: 0.08, wait: { base: 1_000, jitter: 7_000 } },
  confirmation: { base: 120_000, jitter: 240_000 },
});

/** A draw from a spread, in whole seconds: AWS records its times to the second, and so does the ledger. */
export function draw(r: Rand, s: Spread): number {
  return seconds(s.base + r.float() * s.jitter);
}

/** Milliseconds rounded to a whole second. */
export function seconds(ms: number): number {
  return Math.round(ms / 1000) * 1000;
}

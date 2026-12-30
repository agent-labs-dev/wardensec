import {
  type AwsTimeService,
  type AwsTimeSink,
  type LocalClocks,
  systemClocks,
  TrustedClock,
} from "../time/trusted.js";
import { isNow, type Now } from "./kernel/clock.js";

// Trusted time for one fold (3.9 step 1). The kernel picks `early` or `late` per question (kernel/clock.ts), always in
// the direction that cannot help someone who set the node's clock.

export class FoldClock implements AwsTimeSink {
  private readonly trusted: TrustedClock;
  private answers = 0;

  constructor(local: LocalClocks = systemClocks) {
    this.trusted = new TrustedClock(local);
  }

  sent(): number {
    return this.trusted.sent();
  }

  observe(service: AwsTimeService, dateHeader: unknown, sentMono: number): boolean {
    const ok = this.trusted.observe(service, dateHeader, sentMono);
    if (ok) this.answers += 1;
    return ok;
  }

  /** The underlying clock, for `awsNow()` and the skew in milliseconds. */
  get clock(): TrustedClock {
    return this.trusted;
  }

  get awsAnswers(): number {
    return this.answers;
  }
}

export interface FoldTime {
  readonly now: Now;
  /** The readings spread more than 120 s: CLOCK_SKEW (high). */
  readonly skewed: boolean;
  /** How many AWS answers bounded the readings; 0 means the local clock alone. */
  readonly aws_answers: number;
}

/** One clock reading as the kernel takes it: the whole second it falls in, as the verifier's sweep reads its clock. */
export function wholeSecondNow(ms: number): Now {
  const t = Math.floor(ms / 1000) * 1000;
  return { early: t, late: t };
}

/** The two readings the kernel folds at. Throws RangeError if the clock produced something the kernel would refuse. */
export function foldTime(clock: FoldClock): FoldTime {
  const r = clock.clock.reading();
  const now: Now = { early: r.now.early, late: r.now.late };
  if (!isNow(now)) throw new RangeError("trusted time produced no well-formed Now");
  return Object.freeze({ now: Object.freeze(now), skewed: r.skewed, aws_answers: clock.awsAnswers });
}

// Trusted time, one module. Every reader that needs to know what time it is asks here. An answer held in transit
// therefore widens the bounds, never moves them the wrong way: a node clock set back by the hold time still shows as
// skewed, because `late` stays at or after true time.

// Local and AWS time may differ by up to this much before `CLOCK_SKEW` is raised. The bound is exclusive: 120 s is
// fine, 121 s is not.
export const CLOCK_SKEW_LIMIT_MS = 120_000;

// An answer whose request took longer than this to come back is too loose to anchor `awsNow()`.
export const ANCHOR_MAX_ROUND_TRIP_MS = 30_000;

// How much later than the header's own second true AWS time may have been when the header was written.
const HEADER_RESOLUTION_MS = 1_000;

// Two readings of now, in epoch milliseconds, whole seconds. `early <= late` always.
export interface Now {
  readonly early: number;
  readonly late: number;
}

// The services whose `Date` header is read. Only `sts` anchors `awsNow`; every service counts for `early` and `late`.
export type AwsTimeService = "sts" | "s3" | "other";

// The local clocks this module reads. `wall` is the clock a person can set.
export interface LocalClocks {
  wall(): number;
  mono(): number;
}

export const systemClocks: LocalClocks = {
  wall: () => Date.now(),
  mono: () => performance.now(),
};

// What is kept of the AWS answers.
export interface AwsReadings {
  readonly anchor_offset_ms: number | null;
  readonly min_offset_ms: number | null;
  readonly max_offset_ms: number | null;
  readonly slow_readings: number;
}

export interface TrustedTime {
  // The local wall clock when the reading was taken.
  readonly local_ms: number;
  // AWS time now, or null when no STS answer has been read in time.
  readonly aws_ms: number | null;
  // Local minus AWS, or null when AWS time is unknown. Unknown is not zero.
  readonly skew_ms: number | null;
  readonly now: Now;
  // The readings spread more than `CLOCK_SKEW_LIMIT_MS`.
  readonly skewed: boolean;
  // Answers whose round trip was over `ANCHOR_MAX_ROUND_TRIP_MS`, so they did not anchor `awsNow()`.
  readonly slow_readings: number;
}

const IMF_FIXDATE =
  /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} GMT$/;

// A `Date` header in the one form HTTP allows (IMF-fixdate), as epoch milliseconds, or null. The header is read as
// data: a value that does not print back to exactly itself (a wrong weekday, an hour of 25, trailing text) is no
// reading at all.
export function parseAwsDate(value: unknown): number | null {
  if (typeof value !== "string" || value.length !== 29 || !IMF_FIXDATE.test(value)) return null;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms) || new Date(ms).toUTCString() !== value) return null;
  return ms;
}

// The pure core: the readings and one look at the local clocks give the whole answer.
export function readTrusted(readings: AwsReadings, local: { wall_ms: number; mono_ms: number }): TrustedTime {
  const wall = local.wall_ms;
  const aws = readings.anchor_offset_ms === null ? null : Math.round(readings.anchor_offset_ms + local.mono_ms);
  let low = wall;
  let high = wall;
  if (readings.min_offset_ms !== null) low = Math.min(low, readings.min_offset_ms + local.mono_ms);
  if (readings.max_offset_ms !== null) high = Math.max(high, readings.max_offset_ms + local.mono_ms);
  return {
    local_ms: wall,
    aws_ms: aws,
    skew_ms: aws === null ? null : Math.round(wall - aws),
    // Outward to whole seconds: `early` never later and `late` never earlier than a bound.
    now: { early: Math.floor(low / 1000) * 1000, late: Math.ceil(high / 1000) * 1000 },
    skewed: high - low > CLOCK_SKEW_LIMIT_MS,
    slow_readings: readings.slow_readings,
  };
}

// Where AWS answers are reported.
export interface AwsTimeSink {
  sent(): number;
  observe(service: AwsTimeService, dateHeader: unknown, sentMono: number): boolean;
}

// One per run, fold or Lambda invocation.
export class TrustedClock implements AwsTimeSink {
  private anchorOffset: number | null = null;
  private minOffset: number | null = null;
  private maxOffset: number | null = null;
  private slowReadings = 0;

  constructor(private readonly local: LocalClocks = systemClocks) {}

  // The monotonic time a request leaves at.
  sent(): number {
    return this.local.mono();
  }

  // Records one AWS answer: its `Date` header, and the monotonic time its request was sent.
  observe(service: AwsTimeService, dateHeader: unknown, sentMono: number): boolean {
    const aws = parseAwsDate(dateHeader);
    if (aws === null || !Number.isFinite(sentMono)) return false;
    const received = this.local.mono();
    // A send time after the answer arrived is not one; it is read as no time in transit.
    const sent = Math.min(sentMono, received);
    const lower = aws - received;
    const upper = aws + HEADER_RESOLUTION_MS - sent;
    this.minOffset = this.minOffset === null ? lower : Math.min(this.minOffset, lower);
    this.maxOffset = this.maxOffset === null ? upper : Math.max(this.maxOffset, upper);
    if (received - sent > ANCHOR_MAX_ROUND_TRIP_MS) {
      this.slowReadings += 1;
    } else if (service === "sts") {
      this.anchorOffset = this.anchorOffset === null ? lower : Math.max(this.anchorOffset, lower);
    }
    return true;
  }

  reading(): TrustedTime {
    return readTrusted(
      {
        anchor_offset_ms: this.anchorOffset,
        min_offset_ms: this.minOffset,
        max_offset_ms: this.maxOffset,
        slow_readings: this.slowReadings,
      },
      { wall_ms: this.local.wall(), mono_ms: this.local.mono() },
    );
  }

  awsNow(): number | null {
    return this.reading().aws_ms;
  }

  skewMs(): number | null {
    return this.reading().skew_ms;
  }

  now(): Now {
    return this.reading().now;
  }
}

import { readFileSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { SELF_CODES, selfCodeArea } from "../rules/selfcodes/index.js";
import {
  ANCHOR_MAX_ROUND_TRIP_MS,
  type AwsTimeService,
  CLOCK_SKEW_LIMIT_MS,
  type LocalClocks,
  parseAwsDate,
  readTrusted,
  TrustedClock,
} from "./trusted.js";

const DAY_MS = 86_400_000;
// AWS time in every case below. Whole seconds, as a Date header carries it.
const T = Date.parse("2026-09-08T06:00:00Z");

function header(ms: number): string {
  return new Date(ms).toUTCString();
}

// A local wall clock and a monotonic clock the test moves by hand.
class FakeLocal implements LocalClocks {
  constructor(
    public wallMs: number,
    public monoMs = 1_000,
  ) {}
  wall(): number {
    return this.wallMs;
  }
  mono(): number {
    return this.monoMs;
  }
  // Real time passes: both clocks move together.
  pass(ms: number): void {
    this.wallMs += ms;
    this.monoMs += ms;
  }
}

// One answer that came straight back: sent and received at the same monotonic time.
function see(t: TrustedClock, service: AwsTimeService, dateHeader: unknown): boolean {
  return t.observe(service, dateHeader, t.sent());
}

describe("parseAwsDate", () => {
  it("reads an IMF-fixdate Date header to epoch milliseconds", () => {
    expect(parseAwsDate("Tue, 08 Sep 2026 06:00:00 GMT")).toBe(T);
    expect(parseAwsDate(header(T + 7_000))).toBe(T + 7_000);
  });

  it("refuses every other shape, so a header is a number or nothing", () => {
    for (const bad of [
      "",
      "2026-09-08T06:00:00Z",
      "Tue, 08 Sep 2026 06:00:00 UTC",
      "Tue, 8 Sep 2026 06:00:00 GMT",
      "Mon, 08 Sep 2026 06:00:00 GMT", // the weekday does not match the date
      "Tue, 08 Sep 2026 06:00:00 GMT ",
      "Tue, 08 Sep 2026 25:00:00 GMT",
      "Tue, 08 Sep 2026 06:00:00 GMT\r\nX-Injected: 1",
      "x".repeat(10_000),
    ]) {
      expect(parseAwsDate(bad), bad.slice(0, 40)).toBeNull();
    }
    expect(parseAwsDate(undefined)).toBeNull();
    expect(parseAwsDate(42 as unknown)).toBeNull();
  });
});

describe("skewMs: local minus AWS (sign and value)", () => {
  it("is positive when the local clock is ahead of AWS", () => {
    const local = new FakeLocal(T + 90_000);
    const t = new TrustedClock(local);
    see(t, "sts", header(T));
    expect(t.skewMs()).toBe(90_000);
  });

  it("is negative when the local clock is behind AWS", () => {
    const local = new FakeLocal(T - 400 * DAY_MS);
    const t = new TrustedClock(local);
    see(t, "sts", header(T));
    expect(t.skewMs()).toBe(-400 * DAY_MS);
  });

  it("is zero when the clocks agree, and stays the same as real time passes", () => {
    const local = new FakeLocal(T);
    const t = new TrustedClock(local);
    see(t, "sts", header(T));
    expect(t.skewMs()).toBe(0);
    local.pass(3_600_000);
    expect(t.skewMs()).toBe(0);
    expect(t.awsNow()).toBe(T + 3_600_000);
  });

  it("is null, never zero, while no STS answer has been read", () => {
    const t = new TrustedClock(new FakeLocal(T + 400 * DAY_MS));
    expect(t.skewMs()).toBeNull();
    expect(t.awsNow()).toBeNull();
    // Another service's header is a reading for early and late, not the anchor.
    see(t, "s3", header(T));
    expect(t.skewMs()).toBeNull();
    expect(t.awsNow()).toBeNull();
  });

  it("follows the local clock when someone steps it mid-run, while awsNow does not move", () => {
    const local = new FakeLocal(T);
    const t = new TrustedClock(local);
    see(t, "sts", header(T));
    local.pass(10_000);
    local.wallMs += 400 * DAY_MS; // the wall clock jumps; the monotonic clock does not
    expect(t.awsNow()).toBe(T + 10_000);
    expect(t.skewMs()).toBe(400 * DAY_MS);
  });

  it("anchors to the closest STS answer, which is the newest while answers come straight back", () => {
    const local = new FakeLocal(T + 30_000);
    const t = new TrustedClock(local);
    see(t, "sts", header(T));
    local.pass(60_000);
    see(t, "sts", header(T + 61_000)); // a second later than the first answer predicts
    expect(t.awsNow()).toBe(T + 61_000);
    expect(t.skewMs()).toBe(29_000);
  });

  it("is a whole number of milliseconds", () => {
    const local = new FakeLocal(T + 1_234.567, 5.25);
    const t = new TrustedClock(local);
    see(t, "sts", header(T));
    local.monoMs += 0.5;
    local.wallMs += 0.5;
    expect(Number.isInteger(t.skewMs())).toBe(true);
    expect(Number.isInteger(t.awsNow())).toBe(true);
  });
});

describe("Now {early, late}", () => {
  it("is the smaller and larger of the local clock and every AWS reading, in whole seconds", () => {
    const local = new FakeLocal(T + 200_400);
    const t = new TrustedClock(local);
    see(t, "sts", header(T));
    see(t, "s3", header(T + 5_000));
    const now = t.now();
    expect(now.early).toBe(T);
    // 200.4 s rounds out to 201 s: late rounds up, early rounds down.
    expect(now.late).toBe(T + 201_000);
    expect(now.early % 1000).toBe(0);
    expect(now.late % 1000).toBe(0);
  });

  it("is the local clock alone when no AWS answer has been read", () => {
    const t = new TrustedClock(new FakeLocal(T + 1_500));
    expect(t.now()).toEqual({ early: T + 1_000, late: T + 2_000 });
  });

  it("carries each reading forward on the monotonic clock", () => {
    const local = new FakeLocal(T);
    const t = new TrustedClock(local);
    see(t, "s3", header(T - 3_000));
    local.pass(60_000);
    expect(t.now()).toEqual({ early: T + 57_000, late: T + 60_000 });
  });

  it("a forged Date header far ahead moves only late; early holds and awsNow keeps to STS", () => {
    const local = new FakeLocal(T);
    const t = new TrustedClock(local);
    see(t, "sts", header(T));
    see(t, "s3", header(T + 365 * DAY_MS));
    const r = t.reading();
    expect(r.now.early).toBe(T);
    // The header's own second: true AWS time may have been up to a second past it.
    expect(r.now.late).toBe(T + 365 * DAY_MS + 1_000);
    expect(r.aws_ms).toBe(T);
    expect(r.skew_ms).toBe(0);
    // The readings disagree by a year, so the code is raised even though the anchor agrees with the node.
    expect(r.skewed).toBe(true);
  });

  it("keeps three numbers and a count however many answers arrive", () => {
    const local = new FakeLocal(T);
    const t = new TrustedClock(local);
    for (let i = 0; i < 50_000; i++) see(t, i % 2 === 0 ? "s3" : "sts", header(T - (i % 7) * 1_000));
    expect(t.now()).toEqual({ early: T - 6_000, late: T + 1_000 });
    // The instance's own state is the clocks it reads and four scalars, never a list of what it saw.
    const state = Object.entries(t).filter(([key]) => key !== "local");
    expect(state.map(([key]) => key).sort()).toEqual(["anchorOffset", "maxOffset", "minOffset", "slowReadings"]);
    for (const [key, value] of state) expect(typeof value, key).toBe("number");
    expect(Object.keys(t.reading()).sort()).toEqual([
      "aws_ms",
      "local_ms",
      "now",
      "skew_ms",
      "skewed",
      "slow_readings",
    ]);
  });

  it("ignores a header that does not parse", () => {
    const local = new FakeLocal(T);
    const t = new TrustedClock(local);
    expect(see(t, "sts", "yesterday")).toBe(false);
    expect(see(t, "sts", undefined)).toBe(false);
    expect(t.awsNow()).toBeNull();
    expect(t.now()).toEqual({ early: T, late: T });
  });
});

describe("CLOCK_SKEW", () => {
  it("is raised when the readings spread more than 120 s, and not at 120 s", () => {
    for (const [offset, skewed] of [
      [0, false],
      [119_000, false],
      [CLOCK_SKEW_LIMIT_MS, false],
      [121_000, true],
      [-121_000, true],
      [400 * DAY_MS, true],
    ] as const) {
      const t = new TrustedClock(new FakeLocal(T + offset));
      see(t, "sts", header(T));
      expect(t.reading().skewed, String(offset)).toBe(skewed);
    }
  });

  it("is not raised when AWS time is unknown: unknown is a different state from skewed", () => {
    const r = new TrustedClock(new FakeLocal(T)).reading();
    expect(r.skewed).toBe(false);
    expect(r.aws_ms).toBeNull();
  });

  it("is one code, declared once in the authority area with its band, runbook and owning channel", () => {
    expect(SELF_CODES.CLOCK_SKEW).toEqual({
      band: ["high", "high"],
      degrades: true,
      title: "Local clock and AWS time differ by more than 120 seconds",
      runbook: "R-01",
      channel: "notice",
    });
    expect(selfCodeArea("CLOCK_SKEW")).toBe("authority");
    // This module raises nothing and declares nothing: it says `skewed`, and the run raises the code.
    expect(readFileSync(new URL("./trusted.ts", import.meta.url), "utf8")).not.toMatch(/["']CLOCK_SKEW["']/);
    expect(CLOCK_SKEW_LIMIT_MS).toBe(120_000);
  });
});

describe("an answer held in transit", () => {
  it("widens the bounds, so a node clock set back by the hold time is still skewed", () => {
    // True time is T at monotonic 1_000. Someone sets the wall clock back 50 minutes and holds the STS answer
    // 50 minutes: AWS wrote the header at T, the run receives it at T + 50 min.
    const hold = 50 * 60_000;
    const local = new FakeLocal(T, 1_000);
    const t = new TrustedClock(local);
    const sent = t.sent();
    local.pass(hold);
    local.wallMs -= hold;
    expect(t.observe("sts", header(T), sent)).toBe(true);
    const r = t.reading();
    const trueNow = T + hold;
    expect(r.now.late).toBeGreaterThanOrEqual(trueNow);
    expect(r.now.early).toBeLessThanOrEqual(trueNow);
    expect(r.skewed).toBe(true);
    // Too slow to anchor: AWS time is unknown rather than 50 minutes late, and the slow answer is counted.
    expect(r.aws_ms).toBeNull();
    expect(r.slow_readings).toBe(1);
  });

  it("anchors an answer that came back within the bound, and not one that came back after it", () => {
    for (const [rtt, anchored] of [
      [ANCHOR_MAX_ROUND_TRIP_MS, true],
      [ANCHOR_MAX_ROUND_TRIP_MS + 1, false],
    ] as const) {
      const local = new FakeLocal(T, 1_000);
      const t = new TrustedClock(local);
      const sent = t.sent();
      local.pass(rtt);
      t.observe("sts", header(T), sent);
      expect(t.awsNow() !== null, String(rtt)).toBe(anchored);
      expect(t.reading().slow_readings, String(rtt)).toBe(anchored ? 0 : 1);
    }
  });

  it("keeps late at or after true time to the header's whole second", () => {
    // AWS wrote the header at T + 999 ms, which the header floors to T.
    const local = new FakeLocal(T + 999, 1_000);
    const t = new TrustedClock(local);
    see(t, "sts", header(T + 999));
    expect(t.now().late).toBeGreaterThanOrEqual(T + 999);
  });

  it("a slower STS answer arriving after a fresher one never moves awsNow back", () => {
    const local = new FakeLocal(T, 1_000);
    const t = new TrustedClock(local);
    // A request sent now is answered at T but held 20 s (inside the anchor bound).
    const heldSent = t.sent();
    local.pass(10_000);
    // Meanwhile a fresh answer comes straight back.
    see(t, "sts", header(T + 10_000));
    expect(t.awsNow()).toBe(T + 10_000);
    local.pass(10_000);
    t.observe("sts", header(T), heldSent);
    expect(t.awsNow()).toBe(T + 20_000);
    expect(t.skewMs()).toBe(0);
    expect(t.reading().skewed).toBe(false);
  });

  it("reads a send time after the answer arrived as no time in transit, and refuses one that is not a number", () => {
    const local = new FakeLocal(T, 1_000);
    const t = new TrustedClock(local);
    expect(t.observe("sts", header(T), 9_999_999)).toBe(true);
    expect(t.awsNow()).toBe(T);
    expect(t.now()).toEqual({ early: T, late: T + 1_000 });
    expect(new TrustedClock(local).observe("sts", header(T), Number.NaN)).toBe(false);
  });
});

describe("trusted.ts has no dependency", () => {
  it("imports nothing at run time, so the notary, gate, verifier and Witness may carry it", () => {
    const text = readFileSync(new URL("./trusted.ts", import.meta.url), "utf8");
    const sf = ts.createSourceFile("trusted.ts", text, ts.ScriptTarget.ES2022, true);
    const runtime: string[] = [];
    sf.forEachChild((n) => {
      if (ts.isImportDeclaration(n) && n.importClause?.isTypeOnly !== true) {
        runtime.push((n.moduleSpecifier as ts.StringLiteral).text);
      }
      if (ts.isExportDeclaration(n) && n.moduleSpecifier !== undefined && !n.isTypeOnly) {
        runtime.push((n.moduleSpecifier as ts.StringLiteral).text);
      }
    });
    expect(runtime).toEqual([]);
    expect(text).not.toMatch(/\brequire\(|\bimport\(/);
  });
});

describe("readTrusted (the pure core)", () => {
  it("gives the same reading as the clock for the same inputs", () => {
    const local = new FakeLocal(T + 500_000, 9_000);
    const t = new TrustedClock(local);
    see(t, "sts", header(T));
    see(t, "s3", header(T + 2_000));
    expect(
      readTrusted(
        {
          anchor_offset_ms: T - 9_000,
          min_offset_ms: T - 9_000,
          max_offset_ms: T + 3_000 - 9_000,
          slow_readings: 0,
        },
        { wall_ms: T + 500_000, mono_ms: 9_000 },
      ),
    ).toEqual(t.reading());
  });

  it("with no AWS reading, is the local clock and unknown AWS time", () => {
    expect(
      readTrusted(
        { anchor_offset_ms: null, min_offset_ms: null, max_offset_ms: null, slow_readings: 0 },
        { wall_ms: T, mono_ms: 0 },
      ),
    ).toEqual({
      local_ms: T,
      aws_ms: null,
      skew_ms: null,
      now: { early: T, late: T },
      skewed: false,
      slow_readings: 0,
    });
  });
});

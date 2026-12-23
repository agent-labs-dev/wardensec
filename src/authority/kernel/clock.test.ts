import { describe, expect, expectTypeOf, it } from "vitest";
import { property } from "../../testing/rng.js";
import { readTrusted, type Now as TrustedNow } from "../../time/trusted.js";
import {
  askClock,
  CLOCK_QUESTIONS,
  type ClockQuestion,
  civilUtcMs,
  earlyOf,
  formatUtcSeconds,
  fromLastModified,
  hasPassed,
  isNow,
  MAX_UTC_MS,
  type Now,
  type NowQuestion,
  parseUtcSeconds,
  readingFor,
} from "./clock.js";

// Time, read in the safe direction. The kernel never reads a clock. It is handed `Now {early, late}` by trusted time
// (src/time/trusted.ts), and every comparison it makes is tagged with the question it answers. The question decides
// which reading counts: power begins late, quiet and power end early, restraint lasts, and a license cannot be expired
// by a clock forged forward. When the two readings would give different answers, the fold names the question
// (CLOCK_SKEW_DECISIVE).

const S = 1000;
const T0 = Date.UTC(2026, 9, 3, 12, 0, 0);

// The design's table, written out again by hand. The test holds the code to it, row by row.
const DESIGN_TABLE: Record<ClockQuestion, "early" | "late" | "last_modified"> = {
  lock_matured: "early",
  not_before_passed: "early",
  license_started: "early",
  quiet_ended: "late",
  order_ended: "late",
  pending_ended: "late",
  invite_ended: "late",
  defend_box_ended: "late",
  freeze_lapsed: "early",
  countermand_window_closed: "early",
  license_expired: "early",
  record_in_window: "last_modified",
};

const NOW_QUESTIONS = (Object.keys(CLOCK_QUESTIONS) as ClockQuestion[]).filter(
  (q): q is NowQuestion => CLOCK_QUESTIONS[q].reading !== "last_modified",
);

describe("the question table", () => {
  it("has exactly the design's questions, each with the design's reading", () => {
    expect(Object.keys(CLOCK_QUESTIONS).sort()).toEqual(Object.keys(DESIGN_TABLE).sort());
    for (const q of Object.keys(DESIGN_TABLE) as ClockQuestion[]) {
      expect(CLOCK_QUESTIONS[q].reading, q).toBe(DESIGN_TABLE[q]);
      expect(CLOCK_QUESTIONS[q].why.length, q).toBeGreaterThan(0);
    }
  });

  it("is frozen, so no caller can change a reading at run time", () => {
    expect(Object.isFrozen(CLOCK_QUESTIONS)).toBe(true);
    for (const q of Object.keys(CLOCK_QUESTIONS) as ClockQuestion[]) {
      expect(Object.isFrozen(CLOCK_QUESTIONS[q]), q).toBe(true);
    }
  });

  it("never takes an answer that moves the license from `late`", () => {
    for (const q of Object.keys(CLOCK_QUESTIONS) as ClockQuestion[]) {
      if (q.startsWith("license_")) expect(CLOCK_QUESTIONS[q].reading, q).toBe("early");
    }
  });

  it("ends quiet and power on `late` and begins power on `early`", () => {
    for (const q of ["quiet_ended", "order_ended", "pending_ended", "invite_ended", "defend_box_ended"] as const) {
      expect(readingFor(q)).toBe("late");
    }
    for (const q of ["lock_matured", "not_before_passed", "license_started"] as const) {
      expect(readingFor(q)).toBe("early");
    }
  });

  it("keeps restraint on `early`", () => {
    expect(readingFor("freeze_lapsed")).toBe("early");
    expect(readingFor("countermand_window_closed")).toBe("early");
  });

  it("answers the window question from S3 LastModified, never from a clock in the folder", () => {
    expect(readingFor("record_in_window")).toBe("last_modified");
    expect(NOW_QUESTIONS).not.toContain("record_in_window");
    // It cannot be asked of a Now: the type refuses it, and so does the code.
    // @ts-expect-error record_in_window is not a NowQuestion
    expect(() => hasPassed({ early: T0, late: T0 }, "record_in_window", T0)).toThrow(RangeError);
  });
});

describe("hasPassed: every tagged question picks its reading", () => {
  it("reads `early` or `late` exactly as the table says, with the boundary included", () => {
    const now: Now = { early: T0, late: T0 + 60 * S };
    for (const q of NOW_QUESTIONS) {
      const reading = CLOCK_QUESTIONS[q].reading === "early" ? now.early : now.late;
      expect(hasPassed(now, q, reading).passed, `${q} at its own reading`).toBe(true);
      expect(hasPassed(now, q, reading + 1).passed, `${q} one ms after its reading`).toBe(false);
    }
  });

  it("a lock does not mature on a clock forged forward", () => {
    // The node's clock says the lock matured an hour ago; AWS says it has not.
    const now: Now = { early: T0, late: T0 + 3600 * S };
    expect(hasPassed(now, "lock_matured", T0 + 1800 * S)).toEqual({ passed: false, decisive: true });
  });

  it("a quieting record ends on a clock forged forward", () => {
    const now: Now = { early: T0, late: T0 + 3600 * S };
    expect(hasPassed(now, "quiet_ended", T0 + 1800 * S)).toEqual({ passed: true, decisive: true });
  });

  it("a forged clock does not expire the license, and the skew is decisive", () => {
    const now: Now = { early: T0, late: T0 + 400 * 86_400 * S };
    expect(hasPassed(now, "license_expired", T0 + 30 * 86_400 * S)).toEqual({ passed: false, decisive: true });
  });

  it("a freeze does not lapse early on a clock forged forward", () => {
    const now: Now = { early: T0, late: T0 + 600 * S };
    expect(hasPassed(now, "freeze_lapsed", T0 + 300 * S).passed).toBe(false);
  });

  it("a pair that straddles a boundary is decisive; a pair on one side is not", () => {
    for (const q of NOW_QUESTIONS) {
      const now: Now = { early: T0, late: T0 + 10 * S };
      expect(hasPassed(now, q, T0 + 5 * S).decisive, `${q} straddles`).toBe(true);
      expect(hasPassed(now, q, T0).decisive, `${q} at early: both passed`).toBe(false);
      expect(hasPassed(now, q, T0 + 10 * S).decisive, `${q} at late: early has not`).toBe(true);
      expect(hasPassed(now, q, T0 + 11 * S).decisive, `${q} after late: neither`).toBe(false);
      expect(hasPassed(now, q, T0 - 1).decisive, `${q} before early: both`).toBe(false);
    }
  });

  it("two equal readings are never decisive", () => {
    property({ seed: 202, runs: 2000 }, (rand) => {
      const t = rand.int(0, 4_000_000_000) * S;
      const at = t + rand.int(-5000, 5000);
      const q = rand.pick(NOW_QUESTIONS);
      expect(hasPassed({ early: t, late: t }, q, at).decisive).toBe(false);
    });
  });

  it("safe time: widening `late` never makes power begin sooner, nor quiet last longer, nor restraint end sooner", () => {
    // P15 at the level of one question: for any early <= late, the answer at {early, late} is the answer at
    // {early, early} for every question read at `early`; for every question read at `late`, widening can only make
    // the quiet or power end sooner (passed turns true, never false).
    property({ seed: 15, runs: 5000 }, (rand) => {
      const early = rand.int(0, 4_000_000_000) * S;
      const late = early + rand.int(0, 100_000) * S;
      const at = early + rand.int(-200_000, 200_000) * S + rand.int(0, 999);
      const q = rand.pick(NOW_QUESTIONS);
      const wide = hasPassed({ early, late }, q, at).passed;
      const narrow = hasPassed({ early, late: early }, q, at).passed;
      if (CLOCK_QUESTIONS[q].reading === "early") expect(wide).toBe(narrow);
      else if (narrow) expect(wide).toBe(true);
    });
  });

  it("refuses a malformed Now or time instead of guessing", () => {
    expect(() => hasPassed({ early: T0 + S, late: T0 }, "lock_matured", T0)).toThrow(RangeError);
    expect(() => hasPassed({ early: Number.NaN, late: T0 }, "lock_matured", T0)).toThrow(RangeError);
    expect(() => hasPassed({ early: T0, late: T0 }, "lock_matured", Number.NaN)).toThrow(RangeError);
    expect(() => hasPassed({ early: T0, late: T0 }, "lock_matured", 1.5)).toThrow(RangeError);
    // @ts-expect-error not a question
    expect(() => hasPassed({ early: T0, late: T0 }, "toString", T0)).toThrow(RangeError);
    // @ts-expect-error not a question
    expect(() => hasPassed({ early: T0, late: T0 }, "__proto__", T0)).toThrow(RangeError);
  });
});

describe("askClock: one fold's questions", () => {
  it("answers each question and names every decisive one once, in table order", () => {
    const now: Now = { early: T0, late: T0 + 120 * S };
    const ask = askClock(now);
    expect(ask.passed("license_expired", T0 + 60 * S)).toBe(false);
    expect(ask.passed("quiet_ended", T0 + 60 * S)).toBe(true);
    expect(ask.passed("quiet_ended", T0 + 90 * S)).toBe(true);
    expect(ask.passed("lock_matured", T0 - 60 * S)).toBe(true);
    expect(ask.passed("order_ended", T0 + 500 * S)).toBe(false);
    expect(ask.decisive()).toEqual(["quiet_ended", "license_expired"]);
  });

  it("names nothing when the readings agree", () => {
    const ask = askClock({ early: T0, late: T0 });
    for (const q of NOW_QUESTIONS) ask.passed(q, T0 + S);
    expect(ask.decisive()).toEqual([]);
  });

  it("hands out a copy, so a caller cannot rewrite what was decisive", () => {
    const ask = askClock({ early: T0, late: T0 + 10 * S });
    ask.passed("lock_matured", T0 + 5 * S);
    const first = ask.decisive() as NowQuestion[];
    first.length = 0;
    expect(ask.decisive()).toEqual(["lock_matured"]);
  });

  it("refuses a malformed Now when it is made", () => {
    expect(() => askClock({ early: T0 + S, late: T0 })).toThrow(RangeError);
  });
});

describe("Now", () => {
  it("is the same type trusted time hands out", () => {
    expectTypeOf<Now>().toEqualTypeOf<TrustedNow>();
  });

  it("isNow accepts every reading trusted time can produce", () => {
    property({ seed: 26, runs: 2000 }, (rand) => {
      const wall = rand.int(1_000_000_000_000, 4_000_000_000_000) + rand.float();
      const mono = rand.int(0, 1_000_000_000) + rand.float();
      const lower = rand.chance(0.2) ? null : wall - mono + rand.int(-500_000, 500_000);
      const upper = lower === null ? null : lower + rand.int(0, 400_000);
      const t = readTrusted(
        { anchor_offset_ms: lower, min_offset_ms: lower, max_offset_ms: upper, slow_readings: 0 },
        { wall_ms: wall, mono_ms: mono },
      );
      expect(isNow(t.now)).toBe(true);
    });
  });

  it("isNow refuses anything else", () => {
    const bad: unknown[] = [
      null,
      undefined,
      T0,
      "now",
      {},
      { early: T0 },
      { late: T0 },
      { early: T0 + S, late: T0 },
      { early: T0 + 1, late: T0 + S },
      { early: T0, late: T0 + 1 },
      { early: Number.NaN, late: T0 },
      { early: T0, late: Number.POSITIVE_INFINITY },
      { early: -S, late: T0 },
      { early: String(T0), late: T0 },
      { early: T0, late: MAX_UTC_MS + S },
    ];
    for (const v of bad) expect(isNow(v), JSON.stringify(v) ?? String(v)).toBe(false);
    expect(isNow({ early: 0, late: 0 })).toBe(true);
    expect(isNow({ early: T0, late: T0 })).toBe(true);
  });
});

describe("RFC 3339 UTC in whole seconds", () => {
  it("reads and writes the one form the header allows", () => {
    expect(parseUtcSeconds("2026-10-03T12:00:00Z")).toBe(T0);
    expect(formatUtcSeconds(T0)).toBe("2026-10-03T12:00:00Z");
    expect(parseUtcSeconds("1970-01-01T00:00:00Z")).toBe(0);
    expect(parseUtcSeconds("9999-12-31T23:59:59Z")).toBe(MAX_UTC_MS);
    expect(parseUtcSeconds("2000-02-29T00:00:00Z")).toBe(Date.UTC(2000, 1, 29));
    expect(parseUtcSeconds("2024-02-29T23:59:59Z")).toBe(Date.UTC(2024, 1, 29, 23, 59, 59));
  });

  it("agrees with the platform's calendar on generated times, both ways", () => {
    property({ seed: 3339, runs: 20_000 }, (rand) => {
      const ms = rand.int(0, MAX_UTC_MS / S) * S;
      const text = new Date(ms).toISOString().replace(".000Z", "Z");
      expect(formatUtcSeconds(ms)).toBe(text);
      expect(parseUtcSeconds(text)).toBe(ms);
    });
  });

  it("refuses every other spelling", () => {
    const bad = [
      "",
      "2026-10-03T12:00:00",
      "2026-10-03T12:00:00.000Z",
      "2026-10-03T12:00:00+00:00",
      "2026-10-03t12:00:00z",
      "2026-10-03 12:00:00Z",
      "2026-10-03T12:00Z",
      "2026-1-03T12:00:00Z",
      "+2026-10-03T12:00:00Z",
      "02026-10-03T12:00:00Z",
      "2026-10-03T12:00:00Z ",
      " 2026-10-03T12:00:00Z",
      "2026-10-03T12:00:00Z\n",
      "2026-00-03T12:00:00Z",
      "2026-13-03T12:00:00Z",
      "2026-10-00T12:00:00Z",
      "2026-10-32T12:00:00Z",
      "2026-09-31T12:00:00Z",
      "2026-02-29T12:00:00Z",
      "1900-02-29T12:00:00Z",
      "2026-10-03T24:00:00Z",
      "2026-10-03T12:60:00Z",
      "2026-10-03T23:59:60Z",
      "1969-12-31T23:59:59Z",
      "2026-10-03T12:00:00Z".replace("1", "١"),
    ];
    for (const text of bad) expect(parseUtcSeconds(text), JSON.stringify(text)).toBeNull();
    expect(parseUtcSeconds(12 as unknown as string)).toBeNull();
  });

  it("writes only whole seconds in range", () => {
    expect(() => formatUtcSeconds(T0 + 1)).toThrow(RangeError);
    expect(() => formatUtcSeconds(-S)).toThrow(RangeError);
    expect(() => formatUtcSeconds(MAX_UTC_MS + S)).toThrow(RangeError);
    expect(() => formatUtcSeconds(Number.NaN)).toThrow(RangeError);
  });
});

describe("civilUtcMs: the kernel's one calendar", () => {
  it("agrees with the platform calendar on every valid field and refuses what the platform would roll over", () => {
    property({ seed: 3901, runs: 5000 }, (rand) => {
      const y = rand.int(100, 9999);
      const mo = rand.int(0, 13);
      const d = rand.int(0, 32);
      const h = rand.int(0, 24);
      const mi = rand.int(0, 60);
      const s = rand.int(0, 60);
      const ms = Date.UTC(y, mo - 1, d, h, mi, s);
      const back = new Date(ms);
      const valid =
        back.getUTCFullYear() === y &&
        back.getUTCMonth() === mo - 1 &&
        back.getUTCDate() === d &&
        back.getUTCHours() === h &&
        back.getUTCMinutes() === mi &&
        back.getUTCSeconds() === s;
      expect(civilUtcMs(y, mo, d, h, mi, s)).toBe(valid ? ms : null);
    });
    expect(civilUtcMs(2024, 2, 29, 0, 0, 0)).toBe(Date.UTC(2024, 1, 29));
    expect(civilUtcMs(2100, 2, 29, 0, 0, 0)).toBeNull();
    expect(civilUtcMs(2000, 2, 29, 0, 0, 0)).toBe(Date.UTC(2000, 1, 29));
    expect(civilUtcMs(10_000, 1, 1, 0, 0, 0)).toBeNull();
    for (const bad of [-1, 1.5, Number.NaN]) expect(civilUtcMs(2026, 1, 1, 0, 0, bad), String(bad)).toBeNull();
  });
});

describe("AwsInstant: the instant a judgement is made at", () => {
  it("is made from a LastModified or a Now's early reading, and from nothing malformed", () => {
    expect(fromLastModified(1_000)).toBe(1_000);
    expect(earlyOf({ early: 2_000, late: 5_000 })).toBe(2_000);
    for (const bad of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => fromLastModified(bad), String(bad)).toThrow(RangeError);
    }
    expect(() => earlyOf({ early: 5_000, late: 2_000 })).toThrow(RangeError);
  });
});

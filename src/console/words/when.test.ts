import { describe, expect, it } from "vitest";
import {
  clockOrDateTimeWords,
  dateTimeWords,
  dateWords,
  durationWords,
  isoDateTimeWords,
  isoDateWords,
  spanWords,
} from "./when.js";

const AT = Date.parse("2026-09-12T10:00:42Z");

describe("the console's one date format", () => {
  it("writes a day, a moment, and a time of day one way", () => {
    expect(dateWords(AT)).toBe("12 Sep 2026");
    expect(dateTimeWords(AT)).toBe("12 Sep 2026, 10:00 UTC");
    expect(isoDateTimeWords("2026-09-12T10:00:42Z")).toBe("12 Sep 2026, 10:00 UTC");
    expect(isoDateWords("2026-09-12")).toBe("12 Sep 2026");
    expect(isoDateWords("2026-09-12T23:59:00Z")).toBe("12 Sep 2026");
  });

  it("says the time alone today and tomorrow, and the whole moment on any other day", () => {
    expect(clockOrDateTimeWords(AT, AT - 3_600_000)).toBe("10:00 UTC today");
    expect(clockOrDateTimeWords(AT + 86_400_000, AT)).toBe("10:00 UTC tomorrow");
    expect(clockOrDateTimeWords(AT + 3 * 86_400_000, AT)).toBe("15 Sep 2026, 10:00 UTC");
  });

  it("never prints NaN for a value that is not a time", () => {
    expect(dateTimeWords(Number.NaN)).toBe("an unknown time");
    expect(dateWords(Number.NaN)).toBe("an unknown date");
    expect(isoDateTimeWords("soon")).toBe("soon");
    expect(isoDateWords("")).toBe("");
  });
});

describe("a span that has passed", () => {
  const at = (iso: string) => Date.parse(iso);
  const now = at("2026-11-13T01:00:00Z");
  it("names only the clock when it was today", () => {
    expect(spanWords(at("2026-11-13T00:10:00Z"), at("2026-11-13T00:19:00Z"), now)).toBe("00:10 to 00:19 UTC");
  });
  it("names the date once when it was one earlier day", () => {
    expect(spanWords(at("2026-11-12T22:10:00Z"), at("2026-11-12T22:19:00Z"), now)).toBe(
      "12 Nov 2026, 22:10 UTC to 22:19 UTC",
    );
  });
  it("names both dates when it spans midnight", () => {
    expect(spanWords(at("2026-11-12T23:55:00Z"), at("2026-11-13T00:04:00Z"), now)).toBe(
      "12 Nov 2026, 23:55 UTC to 13 Nov 2026, 00:04 UTC",
    );
  });
  it("preserves seconds and duration on sub-minute spans instead of collapsing to identical minutes", () => {
    expect(spanWords(at("2026-11-13T00:59:03Z"), at("2026-11-13T00:59:53Z"), now)).toBe(
      "00:59:03 to 00:59:53 UTC (50 s)",
    );
    expect(spanWords(at("2026-11-12T09:59:03Z"), at("2026-11-12T09:59:53Z"), now)).toBe(
      "12 Nov 2026, 09:59:03 UTC to 09:59:53 UTC (50 s)",
    );
  });
  it("formats durations under 90 s in seconds and longer durations in minutes, hours, or days", () => {
    expect(durationWords(4_000)).toBe("4 s");
    expect(durationWords(89_000)).toBe("89 s");
    expect(durationWords(90_000)).toBe("2 min");
    expect(durationWords(3_548_000)).toBe("59 min");
    expect(durationWords(7_200_000)).toBe("2 h");
    expect(durationWords(9_000_000)).toBe("2 h 30 min");
    expect(durationWords(72 * 3_600_000)).toBe("3 days");
  });
});

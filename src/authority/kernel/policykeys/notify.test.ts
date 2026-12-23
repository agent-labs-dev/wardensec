import { describe, expect, it } from "vitest";
import { evaluateChange, POLICY_DEFAULTS } from "../policykeys.js";
import type { Json } from "../strictjson.js";

// The digest's shape, classed both ways.

function verdict(change: Record<string, unknown>, before?: Json) {
  return evaluateChange(change, before ?? (POLICY_DEFAULTS[change.key as string] as Json));
}
function classOf(change: Record<string, unknown>, before?: Json): string {
  const v = verdict(change, before);
  return v.ok ? v.class : `refused:${v.reason}`;
}

describe("digest shape", () => {
  const cases: [string, Json, string, Json?][] = [
    // When, not whether: loud both ways.
    ["digest.timezone", "Europe/Berlin", "loud"],
    ["digest.timezone", "Etc/UTC", "loud", "Europe/Berlin"],
    ["digest.board_weekday", "fri", "loud"],
    ["digest.board_weekday", "mon", "loud", "fri"],
    ["digest.max_items", 10, "loud"],
    ["digest.max_items", 3, "quiet"],
    ["digest.critical_reminder_days", 3, "loud"],
    ["digest.critical_reminder_days", 14, "quiet"],
    ["digest.high_reminder_days", 7, "loud"],
    ["digest.high_reminder_days", 60, "quiet"],
    ["digest.quiet_posts", true, "quiet"],
    ["digest.quiet_posts", false, "loud", true],
    ["digest.dashboard", false, "quiet"],
    ["digest.dashboard", true, "loud", false],
    // A notice names the exploited flaw only when a keeper turns ids on; on says more, so it is loud.
    ["notify.vuln_ids", true, "loud"],
    ["notify.vuln_ids", false, "quiet", true],
  ];
  for (const [key, value, want, before] of cases) {
    it(`${key} to ${JSON.stringify(value)} is ${want}`, () => {
      expect(classOf({ key, op: "set", value }, before)).toBe(want);
    });
  }

  it("bounds every quieter digest change to an expiry of at most 90 days", () => {
    const v = verdict({ key: "digest.max_items", op: "set", value: 1 });
    expect(v.ok && v.expires).toEqual({ required: true, max_s: 90 * 86_400 });
  });

  it("refuses a zone name the loader would not read", () => {
    expect(classOf({ key: "digest.timezone", op: "set", value: "europe/berlin" })).toBe("refused:bad_value");
    expect(classOf({ key: "digest.timezone", op: "set", value: "Europe/../x" })).toBe("refused:bad_value");
  });
});

describe("notify.vuln_ids", () => {
  it("is off by default and a boolean", () => {
    expect(POLICY_DEFAULTS["notify.vuln_ids"]).toBe(false);
    expect(classOf({ key: "notify.vuln_ids", op: "set", value: "yes" })).toBe("refused:bad_value");
  });
});

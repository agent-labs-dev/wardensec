import { describe, expect, it } from "vitest";
import { RUN_ID, SHA_A, SHA_B } from "./__fixtures__/samples.js";
import { resolvedEntries, rollResolvedIndex } from "./resolved.js";

const NOW = "2026-09-25T06:00:00Z";

describe("the resolved index (REOPENED history)", () => {
  it("keeps the newest resolution per fingerprint inside the window and drops the rest", () => {
    const index = rollResolvedIndex(
      RUN_ID,
      [
        { fingerprint: SHA_A, resolved_at: "2026-09-01T06:00:00Z" },
        { fingerprint: SHA_B, resolved_at: "2026-08-01T06:00:00Z" },
      ],
      [{ fingerprint: SHA_A, resolved_at: "2026-09-20T06:00:00Z" }],
      NOW,
      30,
    );
    expect(index).toEqual({ v: 1, run_id: RUN_ID, entries: { [SHA_A]: "2026-09-20T06:00:00Z" } });
    // Compared as instants: a millisecond of fractional precision is not "older" because it sorts lower as text.
    const precise = rollResolvedIndex(
      RUN_ID,
      [{ fingerprint: SHA_A, resolved_at: "2026-09-20T06:00:00Z" }],
      [{ fingerprint: SHA_A, resolved_at: "2026-09-20T06:00:00.001Z" }],
      NOW,
      30,
    );
    expect(precise.entries[SHA_A]).toBe("2026-09-20T06:00:00.001Z");
    expect(resolvedEntries(index, NOW, 30)).toEqual([{ fingerprint: SHA_A, resolved_at: "2026-09-20T06:00:00Z" }]);
    expect(resolvedEntries(index, "2026-10-25T06:00:00Z", 30)).toEqual([]);
  });
});

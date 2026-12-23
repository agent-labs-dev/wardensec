import { describe, expect, it } from "vitest";
import { NEW_TODAY_WINDOW_MS, type NewTodayAnswerRow, type NewTodayGroup, newToday } from "./newtoday.js";
import { newTodayOf } from "./page-model.js";
import type { VulnItem } from "./view.js";

const NOW = Date.parse("2026-10-23T12:00:00Z");
const ago = (ms: number) => new Date(NOW - ms).toISOString();
const H = 3_600_000;

const g = (group: string, over: Partial<NewTodayGroup> = {}): NewTodayGroup => ({
  group,
  first_in_feed: ago(48 * H),
  kev_added: null,
  curated_published: null,
  ...over,
});
const a = (group: string, resource: string, answer: NewTodayAnswerRow["answer"]): NewTodayAnswerRow => ({
  group,
  resource,
  answer,
});

describe("newToday", () => {
  it("lists a group first in the feed within 24 hours that matches, with its four counts", () => {
    const rows = newToday(
      [g("G1", { first_in_feed: ago(2 * H) })],
      [
        a("G1", "r1", "affected"),
        a("G1", "r2", "affected"),
        a("G1", "r3", "not_affected"),
        a("G1", "r4", "scanner_reports_none"),
        a("G1", "r5", "could_not_tell"),
      ],
      NOW,
    );
    expect(rows).toEqual([
      {
        group: "G1",
        reasons: ["first_in_feed"],
        newest_ms: NOW - 2 * H,
        counts: { affected: 2, not_affected: 1, scanner_reports_none: 1, could_not_tell: 1 },
      },
    ]);
  });

  it("takes a KEV addition today or yesterday and a curated publication in the window, and not older ones", () => {
    const rows = newToday(
      [
        g("kev-today", { kev_added: "2026-10-23" }),
        g("kev-yesterday", { kev_added: "2026-10-22" }),
        g("kev-old", { kev_added: "2026-10-21" }),
        g("cur", { curated_published: ago(5 * H) }),
        g("cur-old", { curated_published: ago(25 * H) }),
      ],
      ["kev-today", "kev-yesterday", "kev-old", "cur", "cur-old"].map((x) => a(x, "r", "affected")),
      NOW,
    );
    expect(rows.map((r) => r.group).sort()).toEqual(["cur", "kev-today", "kev-yesterday"]);
    expect(rows.find((r) => r.group === "cur")?.reasons).toEqual(["curated"]);
    expect(rows.find((r) => r.group === "kev-today")?.reasons).toEqual(["kev_added"]);
  });

  it("leaves out a new group that matches nothing, and one whose only answers are not affected or unknown", () => {
    const rows = newToday(
      [g("none", { first_in_feed: ago(H) }), g("quiet", { first_in_feed: ago(H) })],
      [a("quiet", "r1", "not_affected"), a("quiet", "r2", "could_not_tell")],
      NOW,
    );
    expect(rows).toEqual([]);
  });

  it("counts a resource once per group, by its strongest answer", () => {
    const [row] = newToday(
      [g("G", { first_in_feed: ago(H) })],
      [a("G", "r1", "could_not_tell"), a("G", "r1", "affected"), a("G", "r1", "scanner_reports_none")],
      NOW,
    );
    expect(row?.counts).toEqual({ affected: 1, not_affected: 0, scanner_reports_none: 0, could_not_tell: 0 });
  });

  it("lists a group once however many reasons it has, newest first, then most affected, then by key", () => {
    const rows = newToday(
      [
        g("b", { first_in_feed: ago(3 * H) }),
        g("a", { first_in_feed: ago(3 * H) }),
        g("c", { first_in_feed: ago(H), curated_published: ago(2 * H) }),
        g("c", { first_in_feed: ago(H) }),
      ],
      [a("a", "r1", "affected"), a("b", "r1", "affected"), a("b", "r2", "affected"), a("c", "r1", "affected")],
      NOW,
    );
    expect(rows.map((r) => r.group)).toEqual(["c", "b", "a"]);
    expect(rows[0]?.reasons).toEqual(["first_in_feed", "curated"]);
  });

  it("ignores an instant in the future or one that does not parse, and the window is exactly 24 hours", () => {
    expect(NEW_TODAY_WINDOW_MS).toBe(24 * H);
    const rows = newToday(
      [
        g("future", { first_in_feed: new Date(NOW + H).toISOString() }),
        g("bad", { first_in_feed: "soon" }),
        g("edge", { first_in_feed: ago(24 * H) }),
        g("inside", { first_in_feed: ago(24 * H - 1000) }),
      ],
      ["future", "bad", "edge", "inside"].map((x) => a(x, "r", "affected")),
      NOW,
    );
    expect(rows.map((r) => r.group)).toEqual(["inside"]);
  });
});

describe("newTodayOf: the page's producer over the run's view", () => {
  const item = (group: string, eid: string, first: string) =>
    ({ group, eid, first_in_feed: first, match: { advisory: group, resource: eid } }) as unknown as VulnItem;

  it("counts each match of a group first in the feed today as affected, and leaves older groups out", () => {
    const rows = newTodayOf(
      [item("G1", "e/1", ago(2 * H)), item("G1", "e/2", ago(2 * H)), item("OLD", "e/3", ago(30 * H))],
      NOW,
    );
    expect(rows.map((r) => [r.group, r.counts.affected])).toEqual([["G1", 2]]);
    expect(newTodayOf([item("OLD", "e/3", ago(30 * H))], NOW)).toEqual([]);
  });
});

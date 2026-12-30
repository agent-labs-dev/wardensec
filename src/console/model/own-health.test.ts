import { describe, expect, it } from "vitest";
import { alarmNameOf } from "../../obs/plane.js";
import { dashboardInput, dashFid } from "../../render/__fixtures__/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import type { ConsoleHealthRead } from "../types.js";
import { alarmsClearAt, ownCount } from "./own-health.js";

// The one count of Warden's open checks on itself that every page gives: a sentence counts once, a newer change check's
// board adds what it found and removes what it resolved, and a code the console reads as settled is left out.

type Sev = "high" | "medium" | "low" | "info";
interface Row {
  readonly title: string;
  readonly severity: Sev;
  readonly state?: "NEW" | "PERSISTING" | "RESOLVED";
}

const GENESIS = "The first signature verified, with the choices it carried";
const SOLO = "A change signed by the only approver is waiting out its solo lock";
const REFUSED = "A signed record was refused";
const UNKNOWN = "A self check this console does not know";

function boardWith(rows: readonly Row[]): DashboardInput {
  const base = DashboardInput.parse(dashboardInput());
  const like = base.findings[0] as DashboardInput["findings"][number];
  const own = rows.map((r, i) => ({
    ...like,
    fid: dashFid(30 + i),
    rule_id: "V-025",
    title: r.title,
    severity: r.severity,
    state: r.state ?? "NEW",
  }));
  // The sample board's own rows are left off, so each case's rows are the only ones.
  return { ...base, findings: [...base.findings.filter((f) => f.rule_id !== "V-025"), ...own] };
}

// A change check that started an hour after the full scan finished, with its own rows at the same ids.
function hourlyAfter(full: DashboardInput, rows: readonly Row[]): DashboardInput {
  const b = boardWith(rows);
  return { ...b, run: { ...b.run, started: new Date(Date.parse(full.run.finished) + 3_600_000).toISOString() } };
}

interface Case {
  readonly name: string;
  readonly board: readonly Row[];
  readonly hourly?: readonly Row[];
  readonly settled?: readonly string[];
  readonly n: number;
  readonly by: readonly [Sev, number][];
}

const CASES: readonly Case[] = [
  { name: "no open row of its own", board: [], n: 0, by: [] },
  {
    name: "one row each, worst first",
    board: [
      { title: GENESIS, severity: "info" },
      { title: REFUSED, severity: "medium" },
    ],
    n: 2,
    by: [
      ["medium", 1],
      ["info", 1],
    ],
  },
  {
    name: "the same sentence twice counts once",
    board: [
      { title: SOLO, severity: "info" },
      { title: SOLO, severity: "info" },
      { title: REFUSED, severity: "medium" },
    ],
    n: 2,
    by: [
      ["medium", 1],
      ["info", 1],
    ],
  },
  {
    name: "a resolved row is not open",
    board: [
      { title: GENESIS, severity: "info", state: "RESOLVED" },
      { title: REFUSED, severity: "medium", state: "PERSISTING" },
    ],
    n: 1,
    by: [["medium", 1]],
  },
  {
    name: "a settled code is left out",
    board: [
      { title: GENESIS, severity: "info" },
      { title: REFUSED, severity: "medium" },
    ],
    settled: ["AUTHORITY_GENESIS"],
    n: 1,
    by: [["medium", 1]],
  },
  {
    name: "a row whose title names no code is never settled",
    board: [{ title: UNKNOWN, severity: "low" }],
    settled: ["AUTHORITY_GENESIS", "AUTHORITY_REFUSED"],
    n: 1,
    by: [["low", 1]],
  },
  {
    name: "a newer change check that resolved a row removes it",
    board: [
      { title: GENESIS, severity: "info" },
      { title: REFUSED, severity: "medium" },
    ],
    hourly: [{ title: GENESIS, severity: "info", state: "RESOLVED" }],
    n: 1,
    by: [["medium", 1]],
  },
  {
    name: "a newer change check's own row is counted, its repeat of the full scan's sentence once",
    board: [{ title: GENESIS, severity: "info" }],
    hourly: [
      { title: GENESIS, severity: "info" },
      { title: SOLO, severity: "high" },
    ],
    n: 2,
    by: [
      ["high", 1],
      ["info", 1],
    ],
  },
];

describe("the one count of Warden's open checks on itself", () => {
  it.each(CASES)("$name", (c) => {
    const board = boardWith(c.board);
    const hourly = c.hourly === undefined ? null : hourlyAfter(board, c.hourly);
    const count = ownCount(board, hourly, c.settled);
    expect(count.n).toBe(c.n);
    expect(count.notes).toHaveLength(c.n);
    expect(new Set(count.notes.map((n) => n.text)).size).toBe(c.n);
    expect(count.by.map((b) => [b.severity, b.n])).toEqual(c.by);
    expect(count.by.reduce((s, b) => s + b.n, 0)).toBe(c.n);
  });

  it("counts nothing when the board was not read", () => {
    expect(ownCount(null)).toEqual({ n: 0, by: [], notes: [] });
  });
});

describe("when the alarms that setup rang are due to clear", () => {
  const since = "2026-12-07T10:40:00Z";
  const alarm = (name: "deadman_full" | "deadman_log" | "error_burst") => ({
    alarm: name,
    since,
    read_at: "2026-12-07T11:00:00Z",
    starting: true,
  });
  const read = {
    pagingWindow: { started: "2026-12-07T10:45:00Z", intervals: { full: 21_600, log: 3600 } },
    paging: [alarm("deadman_full"), alarm("deadman_log")],
  } as unknown as ConsoleHealthRead;
  const rings = (...names: ("deadman_full" | "deadman_log" | "error_burst")[]) =>
    names.map((name) => ({ name: alarmNameOf(name), since }));
  const now = Date.parse("2026-12-07T11:05:00Z");

  it("gives the time of the last of them, and none where it is not known for one", () => {
    const full = "2026-12-07T16:45:00.000Z";
    expect(alarmsClearAt(read, rings("deadman_full"), now)).toBe(full);
    expect(alarmsClearAt(read, rings("deadman_log", "deadman_full"), now)).toBe(full);
    expect(Date.parse(alarmsClearAt(read, rings("deadman_log"), now) ?? "")).toBeLessThan(Date.parse(full));
    expect(alarmsClearAt(read, rings("deadman_full", "error_burst"), now)).toBeNull();
    expect(alarmsClearAt(null, rings("deadman_full"), now)).toBeNull();
    expect(alarmsClearAt(read, [], now)).toBeNull();
    // Past its time it is no leftover of setup any more.
    expect(alarmsClearAt(read, rings("deadman_full"), Date.parse(full))).toBeNull();
  });
});

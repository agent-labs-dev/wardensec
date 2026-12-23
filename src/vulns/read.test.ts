import { describe, expect, it } from "vitest";
import type { PlatformRaw } from "./inventory.js";
import type { VulnMatch } from "./match/index.js";
import { advanceOpen, type OpenState } from "./open.js";
import { readFeedState, readOpenMatches, readVulnView } from "./read.js";

// a missing object is not read, never an empty view; a prior open match closes on positive evidence alone.

describe("the readers", () => {
  it("an object that is missing is not read, and one that does not read is unreadable, never an empty view", async () => {
    const missing = { getJson: () => Promise.resolve(null) } as never;
    expect(await readVulnView(missing, "x" as never, "r" as never)).toEqual({ read: false, reason: "missing" });
    expect(await readOpenMatches(missing, "x" as never)).toEqual({ read: false, reason: "missing" });
    expect(await readFeedState(missing, "x" as never)).toEqual({ read: false, reason: "missing" });
    const broken = { getJson: () => Promise.reject(new Error("bad")) } as never;
    expect(await readOpenMatches(broken, "x" as never)).toEqual({ read: false, reason: "unreadable" });
  });
});

const RES = "arn:aws:rds:eu-west-1:123456789012:db:orders";
const pg = (version: string): PlatformRaw => ({
  resource: RES,
  identity_class: "aws_engine",
  name: "rds/postgres",
  version,
  reported_by: "aws",
});
const match = (installed: string): VulnMatch =>
  ({ kind: "vuln.match", resource: RES, advisory: "CVE-1", status: "affected", installed }) as VulnMatch;
const T1 = "2026-10-01T00:00:00.000Z" as never;
const T2 = "2026-10-02T00:00:00.000Z" as never;

describe("advanceOpen", () => {
  const first = (): OpenState =>
    advanceOpen({ prior: null, matches: [match("16.1")], platforms: [pg("16.1")], now: T1, run_id: "r1" });

  it("raises a match once and keeps its first date while it is still reported", () => {
    const next = advanceOpen({
      prior: first(),
      matches: [match("16.1")],
      platforms: [pg("16.1")],
      now: T2,
      run_id: "r2",
    });
    expect(next.open).toHaveLength(1);
    expect(next.open[0]).toMatchObject({ raised_at: T1, last_seen_at: T2, label: "affected" });
  });

  it("closes a match no longer reported when the API now reports another version, and records the evidence", () => {
    const next = advanceOpen({ prior: first(), matches: [], platforms: [pg("16.5")], now: T2, run_id: "r2" });
    expect(next.open).toEqual([]);
    expect(next.closed).toEqual([
      {
        resource: RES,
        advisory: "CVE-1",
        raised_at: T1,
        closed_at: T2,
        run_id: "r2",
        by: "new_version",
        was: "16.1",
        now_runs: "16.5",
      },
    ]);
  });

  it("losing sight is not a fix: a resource that is gone, or unchanged, stays open with the reason", () => {
    const gone = advanceOpen({ prior: first(), matches: [], platforms: [], now: T2, run_id: "r2" });
    expect(gone.closed).toEqual([]);
    expect(gone.open[0]).toMatchObject({ label: "last_seen_affected", reason: "read_unfinished" });
    const same = advanceOpen({ prior: first(), matches: [], platforms: [pg("16.1")], now: T2, run_id: "r2" });
    expect(same.closed).toEqual([]);
    expect(same.open[0]).toMatchObject({ label: "last_seen_affected", reason: "not_seen" });
  });

  it("carries the digest of the matches it was built from", () => {
    expect(first().matches_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(first().matches_sha256).not.toBe(
      advanceOpen({ prior: null, matches: [], platforms: [], now: T1, run_id: "r1" }).matches_sha256,
    );
  });
});

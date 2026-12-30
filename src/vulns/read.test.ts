import { describe, expect, it } from "vitest";
import { stateKeys } from "../model/manifest.js";
import type { PlatformRaw } from "./inventory.js";
import type { VulnMatch } from "./match/index.js";
import { advanceOpen, type OpenState } from "./open.js";
import { readFeedState, readFirstMatch, readOpenMatches, readVulnView } from "./read.js";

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

describe("a run's first match", () => {
  const RUN = "01JB0000000000000000000000" as never;
  const [OLD, NEW] = ["a".repeat(64), "b".repeat(64)] as [never, never];
  const knowledge = (sha256: string, seq: number, o: object = {}) => ({
    v: 1,
    first_run_at: "2026-10-01T00:00:00.000Z",
    chain: {
      last: { seq, sha256, at: 1, signers: [], from: "head" },
      snapshotSerial: 1,
      resetSerial: 0,
      lastIssued: null,
    },
    held: { delegation: null, snapshotSerial: 1, feedSeq: seq },
    guard: [],
    ...o,
  });
  const view = (matches: string, run_id: string = RUN) => ({
    v: 1,
    run_id,
    at: "2026-10-01T00:00:00.000Z",
    matches_sha256: matches.repeat(64),
    view: { items: [], code: [], cells: [] },
  });
  const read = (objects: Record<string, unknown>) =>
    readFirstMatch(
      {
        getJson: (schema: { parse: (v: unknown) => unknown }, key: string) =>
          Promise.resolve().then(() => (key in objects ? schema.parse(objects[key]) : null)),
      } as never,
      "x" as never,
      RUN,
    );
  const K = stateKeys.firstMatchKnowledge("x" as never, RUN);
  const V = (list: never) => stateKeys.firstMatchView("x" as never, RUN, list);

  it("is the view of the list its knowledge names, and no other", async () => {
    expect(await read({ [V(OLD)]: view("c") })).toEqual({ read: false, reason: "missing" });
    const both = await read({ [K]: knowledge(OLD, 90), [V(OLD)]: view("c"), [V(NEW)]: view("d") });
    expect(both).toMatchObject({ read: true, value: { view: { matches_sha256: "c".repeat(64) } } });
  });

  it("does not read as a mismatched pair", async () => {
    const unreadable = { read: false, reason: "unreadable" };
    expect(await read({ [K]: knowledge(NEW, 92), [V(OLD)]: view("c") })).toEqual(unreadable);
    const other = view("c", "01JB0000000000000000000001");
    expect(await read({ [K]: knowledge(OLD, 90), [V(OLD)]: other })).toEqual(unreadable);
    for (const o of [{ chain: null }, { held: null }, { held: { delegation: null, snapshotSerial: 1, feedSeq: 92 } }])
      expect(await read({ [K]: knowledge(OLD, 90, o), [V(OLD)]: view("c") }), JSON.stringify(o)).toEqual(unreadable);
  });

  it("does not read when its list's issue time is left out or is no time", async () => {
    const { chain } = knowledge(OLD, 90);
    for (const lastIssued of [undefined, "", "yesterday", 1]) {
      const objects = { [K]: knowledge(OLD, 90, { chain: { ...chain, lastIssued } }), [V(OLD)]: view("c") };
      expect(await read(objects), String(lastIssued)).toEqual({ read: false, reason: "unreadable" });
    }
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

import { describe, expect, it } from "vitest";
import { fnd } from "../diff/__fixtures__/records.js";
import type { AccountId, IsoDateTime, RunId } from "../model/index.js";
import type { FindingsBoard, PostRecord, RunListing } from "../state/s3.js";
import { type LogBoardReader, logAnnounced, logBoardSignals, logReadSince } from "./log-announced.js";

const INSTANCE = "wardensec";
const R1 = "01J9Q3ZK2M7HX8ABCDEFGHJKM1" as RunId;
const R2 = "01J9Q3ZK2M7HX8ABCDEFGHJKM2" as RunId;
const R3 = "01J9Q3ZK2M7HX8ABCDEFGHJKM3" as RunId;
const ref = (n: number) => `t/5b0c1d2e-3f40-4a51-8b62-${String(n).padStart(12, "0")}`;
const listing = (run_id: RunId, manifest = true): RunListing => ({ run_id, manifest, post: manifest, started: true });
const board = (run_id: RunId, findings: FindingsBoard["findings"]): FindingsBoard =>
  ({
    schema_version: "1",
    run_id,
    instance_id: INSTANCE,
    report_hash: "0".repeat(64),
    findings,
  }) as unknown as FindingsBoard;

const delivered = { push_status: 200 } as unknown as PostRecord;
function reader(
  boards: Record<string, FindingsBoard | Error | null>,
  runs: RunListing[],
  truncated = false,
  posts: Record<string, PostRecord | null> = {},
): LogBoardReader {
  return {
    listRunsSince: () => Promise.resolve({ runs, truncated }),
    getPost: (id) => Promise.resolve(id in posts ? (posts[id] ?? null) : delivered),
    getFindings: (id) => {
      const b = boards[id];
      return b instanceof Error ? Promise.reject(b) : Promise.resolve(b ?? null);
    },
  };
}

describe("the log findings the change checks announced, for the full scan", () => {
  const stop = fnd("V-002", [{ ref: ref(1), fields: ["event_name"] }], {
    mode: "log",
    first_seen: "2026-09-08T05:00:00Z",
  });
  const later = { ...stop, first_seen: "2026-09-08T05:30:00Z" as typeof stop.first_seen, state: "PERSISTING" as const };
  const posture = fnd("V-002", [{ ref: ref(2), fields: ["event_name"] }], { mode: "state" });
  const resolved = fnd("V-003", [{ ref: ref(3), fields: ["event_name"] }], { mode: "log", state: "RESOLVED" });
  const note = {
    ...fnd("V-003", [{ ref: ref(4), fields: ["event_name"] }], { mode: "log" }),
    facts: { declared_unobserved: true },
  };

  it("takes every open log finding of every board in the window, at its first sighting, and nothing else", async () => {
    const out = await logAnnounced(
      reader({ [R1]: board(R1, [stop, posture, resolved, note]), [R2]: board(R2, [later]) }, [
        listing(R1),
        listing(R2),
      ]),
      INSTANCE,
      0,
    );
    expect([...out.byFingerprint]).toEqual([[stop.fingerprint, { first_seen: "2026-09-08T05:00:00Z" }]]);
    expect(out).toMatchObject({ boards: 2, unread: 0, truncated: false });
  });

  it("holds a finding as told history only while every board told it as history", async () => {
    const hist = (f: typeof stop) => ({ ...f, facts: { ...f.facts, before_install: true } });
    const read = async (a: typeof stop, b: typeof stop) =>
      (
        await logAnnounced(
          reader({ [R1]: board(R1, [a]), [R2]: board(R2, [b]) }, [listing(R1), listing(R2)]),
          INSTANCE,
          0,
        )
      ).byFingerprint.get(stop.fingerprint)?.history;
    expect(await read(hist(stop), hist(later))).toBe(true);
    expect(await read(hist(stop), later)).toBeUndefined();
    expect(await read(stop, hist(later))).toBeUndefined();
  });

  it("takes the latest burst any board told of, whichever board was read first", async () => {
    const told = (f: typeof stop, at: string) => ({
      ...f,
      facts: { ...f.facts, last_burst_at: at, announced_burst_at: at },
    });
    const early = told(stop, "2026-09-08T04:00:00Z");
    const late = told(later, "2026-09-08T05:20:00Z");
    for (const order of [
      [early, late],
      [late, early],
    ]) {
      const out = await logAnnounced(
        reader({ [R1]: board(R1, [order[0] as typeof stop]), [R2]: board(R2, [order[1] as typeof stop]) }, [
          listing(R1),
          listing(R2),
        ]),
        INSTANCE,
        0,
      );
      expect(out.byFingerprint.get(stop.fingerprint)).toEqual({
        first_seen: "2026-09-08T05:00:00Z",
        announced_burst_at: "2026-09-08T05:20:00Z",
      });
    }
  });

  it("takes no burst from a row that entered its board as baseline and was never told", async () => {
    const quiet = { ...stop, facts: { ...stop.facts, last_burst_at: "2026-09-08T04:00:00Z" } };
    const out = await logAnnounced(reader({ [R1]: board(R1, [quiet]) }, [listing(R1)]), INSTANCE, 0);
    expect(out.byFingerprint.has(stop.fingerprint)).toBe(false);
  });

  it("counts a board it could not read, or one of another run or instance, as announcing nothing", async () => {
    const out = await logAnnounced(
      reader(
        { [R1]: new Error("refused"), [R2]: board(R1, [stop]), [R3]: { ...board(R3, [stop]), instance_id: "other" } },
        [listing(R1), listing(R2), listing(R3), listing("01J9Q3ZK2M7HX8ABCDEFGHJKM4" as RunId, false)],
      ),
      INSTANCE,
      0,
    );
    expect(out).toMatchObject({ boards: 0, unread: 3, truncated: false });
    expect(out.byFingerprint.size).toBe(0);
    expect(logBoardSignals(out, "111122223333" as AccountId)).toEqual([
      { code: "COVERAGE_GAP", account: "111122223333", subject: "log_boards", facts: { unread: 3, truncated: false } },
    ]);
  });

  it("takes nothing from a run whose notice was not confirmed delivered, or outside the chain, and calls it no gap", async () => {
    const out = await logAnnounced(
      reader(
        { [R1]: board(R1, [stop]), [R2]: board(R2, [stop]), [R3]: board(R3, [stop]) },
        [listing(R1), { ...listing(R2), unrecorded: true }, { ...listing(R3), post: false }],
        false,
        { [R1]: { push_status: 503 } as unknown as PostRecord },
      ),
      INSTANCE,
      0,
    );
    expect(out).toMatchObject({ boards: 0, unread: 0, undelivered: 3 });
    expect(out.byFingerprint.size).toBe(0);
    expect(logBoardSignals(out, "111122223333" as AccountId)).toEqual([]);
  });

  it("says when the listing was cut short or failed", async () => {
    const cut = await logAnnounced(reader({}, [], true), INSTANCE, 0);
    expect(logBoardSignals(cut, "111122223333" as AccountId)[0]?.facts).toEqual({ unread: 0, truncated: true });
    const whole = await logAnnounced(reader({}, [], false), INSTANCE, 0);
    expect(logBoardSignals(whole, "111122223333" as AccountId)).toEqual([]);
    const failing: LogBoardReader = {
      listRunsSince: () => Promise.reject(new Error("x")),
      getFindings: () => Promise.resolve(null),
      getPost: () => Promise.resolve(null),
    };
    expect(await logAnnounced(failing, INSTANCE, 0)).toMatchObject({ boards: 0, unread: 0, truncated: true });
  });

  it("reads back to where this scan's event reads start, a capped scope's carried start included", () => {
    const now = "2026-09-08T06:00:00Z" as IsoDateTime;
    const plain = logReadSince(now, undefined);
    expect(new Date(plain).toISOString()).toBe("2026-09-07T04:45:00.000Z");
    const carried = { "111122223333/us-east-1": "2026-09-06T20:00:00Z" as IsoDateTime };
    expect(new Date(logReadSince(now, carried)).toISOString()).toBe("2026-09-06T20:00:00.000Z");
  });
});

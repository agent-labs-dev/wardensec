import { describe, expect, it } from "vitest";
import type { SnapshotManifest } from "../model/manifest.js";
import { chainHash } from "../model/manifest.js";
import { ulidTimeMs } from "../state/s3.js";
import {
  judgeShortRead,
  LOOKUP_WALK_HOURS,
  LOOKUP_WALK_MAX,
  lastLookupRead,
  previousReadEnd,
  readFromOf,
} from "./read-continuity.js";

const ACCOUNT = "123456789012";
const REGION = "us-east-1";
const SCOPE = { account: ACCOUNT, region: REGION };
const PREV_STARTED = "2026-09-08T05:30:00.000Z";
// The previous read surely reached its start less the 15-minute lag and the hour CloudTrail may take to deliver.
const PREV_END = "2026-09-08T04:15:00.000Z";
const WINDOW = { from: "2026-09-07T05:45:00.000Z" };

function prev(
  over: { window_hours?: number; status?: string; reached_from?: string; profile?: string; region?: string } = {},
) {
  const to = Date.parse(PREV_END);
  const status = over.status ?? "PARTIAL";
  return {
    profile: over.profile ?? "log",
    started: PREV_STARTED,
    event_window: {
      from: new Date(to - (over.window_hours ?? 25) * 3_600_000).toISOString(),
      to: PREV_END,
      reached_from_by_scope: {},
    },
    coverage: {
      receipts: [
        {
          collector: "cloudtrail-events",
          account: ACCOUNT,
          region: over.region ?? REGION,
          status,
          ...(status === "PARTIAL" ? { reached_from: over.reached_from ?? "2026-09-08T02:00:00.000Z" } : {}),
        },
      ],
    },
  } as unknown as SnapshotManifest;
}

const partial = (reached_from: string) => ({ status: "PARTIAL" as const, reached_from });

// An events read the cap left short at `reached`, with whatever else stopped it.
function read(
  reached: string | undefined,
  over: {
    status?: string;
    reason?: string;
    stop?: string;
    control?: string;
    errors?: number;
    undrainedOrgTrail?: boolean;
  } = {},
) {
  const stop = over.stop ?? "PageBudget";
  return {
    receipt: {
      status: over.status ?? "PARTIAL",
      reason: over.reason ?? "PaginationIncomplete",
      errors: Array.from({ length: over.errors ?? 0 }, () => ({ api: "cloudtrail:LookupEvents", code: "x" })),
      ...(reached === undefined ? {} : { reached_from: reached }),
    },
    families: [
      {
        stop,
        coverage: {
          names: [
            { name: "GetParameter", exhausted: false, stop },
            { name: "GetParameters", exhausted: true },
          ],
        },
      },
    ],
    org_trail: over.undrainedOrgTrail === true ? [{ exhausted: false }] : [],
    controls: [{ status: over.control ?? "PASS" }],
    window: WINDOW,
  } as unknown as Parameters<typeof judgeShortRead>[0];
}

describe("readFromOf", () => {
  it("an OK read vouches for its window, a PARTIAL one from where it reached, any other for nothing", () => {
    const from = Date.parse(WINDOW.from);
    expect(readFromOf({ status: "OK" }, from)).toBe(from);
    expect(readFromOf(partial(PREV_END), from)).toBe(Date.parse(PREV_END));
    expect(readFromOf({ status: "PARTIAL" }, from)).toBeNull();
    expect(readFromOf({ status: "FAILED" }, from)).toBeNull();
    // A failed read vouches for nothing, wherever it stopped.
    expect(readFromOf({ status: "FAILED", reached_from: PREV_END }, from)).toBeNull();
  });
});

describe("judgeShortRead", () => {
  it("a read reaching back to where the previous hourly read ended is whole; one stopping after it is a gap", () => {
    expect(judgeShortRead(read("2026-09-08T03:00:00.000Z"), prev(), SCOPE)).toEqual({ whole: true });
    expect(judgeShortRead(read(PREV_END), prev(), SCOPE)).toEqual({ whole: true });
    expect(judgeShortRead(read("2026-09-08T04:16:00.000Z"), prev(), SCOPE)).toEqual({
      whole: false,
      from: PREV_END,
      to: "2026-09-08T04:16:00.000Z",
      since_last_read: true,
    });
  });

  it("with no previous hourly read the gap runs from the window's start", () => {
    expect(judgeShortRead(read("2026-09-08T03:00:00.000Z"), null, SCOPE)).toEqual({
      whole: false,
      from: WINDOW.from,
      to: "2026-09-08T03:00:00.000Z",
      since_last_read: false,
    });
  });

  it("judges only a read the cap alone left short: any other cause keeps the read's own status", () => {
    const at = "2026-09-08T03:00:00.000Z";
    expect(judgeShortRead(read(at, { status: "OK" }), prev(), SCOPE)).toBeNull();
    expect(judgeShortRead(read(undefined), prev(), SCOPE)).toBeNull();
    expect(judgeShortRead(read(at, { status: "FAILED" }), prev(), SCOPE)).toBeNull();
    // Warden's own last run not seen in the trail: a tamper sign the cap must never hide.
    expect(judgeShortRead(read(at, { control: "FAIL", reason: "FootprintUnverified" }), prev(), SCOPE)).toBeNull();
    expect(judgeShortRead(read(at, { control: "FAIL" }), prev(), SCOPE)).toBeNull();
    expect(judgeShortRead(read(at, { errors: 1 }), prev(), SCOPE)).toBeNull();
    expect(judgeShortRead(read(at, { undrainedOrgTrail: true }), prev(), SCOPE)).toBeNull();
    expect(judgeShortRead(read(at, { stop: "SecondsBudget", reason: "BudgetExhausted" }), prev(), SCOPE)).toBeNull();
    expect(judgeShortRead(read(at, { stop: "Throttled" }), prev(), SCOPE)).toBeNull();
    const sample = read(at);
    const families = [...sample.families, { stop: "Throttled", coverage: { names: [] } }];
    expect(judgeShortRead({ ...sample, families } as typeof sample, prev(), SCOPE)).toBeNull();
  });
});

describe("previousReadEnd", () => {
  it("vouches only through an hourly LookupEvents read of the scope that vouched for anything", () => {
    expect(previousReadEnd(prev(), ACCOUNT, REGION)).toBe(Date.parse(PREV_END));
    expect(previousReadEnd(prev({ status: "OK" }), ACCOUNT, REGION)).toBe(Date.parse(PREV_END));
    expect(previousReadEnd(prev({ status: "FAILED" }), ACCOUNT, REGION)).toBeNull();
    expect(previousReadEnd(prev({ region: "eu-west-1" }), ACCOUNT, REGION)).toBeNull();
    expect(previousReadEnd(prev({ profile: "full" }), ACCOUNT, REGION)).toBeNull();
    expect(previousReadEnd(null, ACCOUNT, REGION)).toBeNull();
  });
});

describe("lastLookupRead", () => {
  const ZERO = "0".repeat(64);
  // A chain of log runs, oldest first, each with what its start marker says started it.
  function chain(triggers: readonly ("scheduled" | "tick" | null)[]) {
    const manifests: SnapshotManifest[] = [];
    let prevHash = ZERO;
    triggers.forEach((_, i) => {
      const run_id = `01J9Q3ZK2M7HX8ABCDEFGH${String(i).padStart(4, "0")}`;
      const report_hash = "a".repeat(64);
      const chain_hash = chainHash(prevHash, report_hash, run_id);
      manifests.push({ run_id, profile: "log", prev_chain_hash: prevHash, chain_hash } as unknown as SnapshotManifest);
      prevHash = chain_hash;
    });
    const store = {
      listRunsSince: async () => ({
        runs: [...manifests].reverse().map((m) => ({ run_id: m.run_id, manifest: true })),
        truncated: false,
      }),
      getRunStart: (id: string) => {
        const t = triggers[manifests.findIndex((m) => m.run_id === id)];
        return Promise.resolve(t === null || t === undefined ? null : { trigger: t });
      },
      getManifest: async (id: string) => manifests.find((m) => m.run_id === id) ?? null,
    };
    return { manifests, store, head: manifests.at(-1) ?? null };
  }

  it("is the baseline itself when a schedule started it", async () => {
    const { store, head } = chain(["scheduled", "scheduled"]);
    expect(await lastLookupRead(store, head)).toBe(head);
  });

  it("steps over one triggered run, and over three, to the hourly run before them", async () => {
    for (const n of [1, 3]) {
      const { store, head, manifests } = chain(["scheduled", ...Array.from({ length: n }, () => "tick" as const)]);
      expect(head?.run_id).not.toBe(manifests[0]?.run_id);
      expect(await lastLookupRead(store, head), `${n}`).toBe(manifests[0]);
    }
  });

  it("joins nothing past a broken chain, an unreadable marker, the walk's cap, or no hourly run at all", async () => {
    const broken = chain(["scheduled", "tick"]);
    const first = broken.manifests[0];
    if (first !== undefined) Object.assign(first, { chain_hash: "b".repeat(64) });
    expect(await lastLookupRead(broken.store, broken.head)).toBeNull();

    const unmarked = chain([null, "tick"]);
    expect(await lastLookupRead(unmarked.store, unmarked.head)).toBeNull();

    const long = chain(["scheduled", ...Array.from({ length: LOOKUP_WALK_MAX + 1 }, () => "tick" as const)]);
    expect(await lastLookupRead(long.store, long.head)).toBeNull();

    // A page cut short may miss the runs nearest the baseline: it joins nothing rather than an older run.
    const cut = chain(["scheduled", "tick"]);
    const since: number[] = [];
    const truncated = {
      ...cut.store,
      listRunsSince: async (ms: number) => ({
        ...(await cut.store.listRunsSince()),
        truncated: true,
        since: since.push(ms),
      }),
    };
    expect(await lastLookupRead(truncated, cut.head)).toBeNull();
    // It lists from shortly before the baseline, not a whole window back.
    expect(since[0]).toBe(ulidTimeMs(cut.head?.run_id ?? "") - LOOKUP_WALK_HOURS * 3_600_000);

    const none = chain(["tick", "tick"]);
    expect(await lastLookupRead(none.store, none.head)).toBeNull();
    expect(await lastLookupRead(none.store, null)).toBeNull();
  });
});

import { describe, expect, it } from "vitest";
import { type BoardFinding, newerHourly } from "../console/pages/findings.js";
import { EVENT_FAMILIES, type EventRecord, Finding, type IsoDateTime } from "../model/index.js";
import { ACCOUNT, baseInput } from "../rules/__fixtures__/estate.js";
import { call, secretH } from "../rules/__fixtures__/V-018.js";
import { BURST_NAMES, burstEvents, dayZeroEstate } from "../rules/__fixtures__/V-043.js";
import { V018 } from "../rules/core/V-018.js";
import { V043 } from "../rules/core/V-043.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import { laterPrior } from "../rules/shared/bursts.js";
import type { Rule, RuleCtx } from "../rules/types.js";
import { fullAnnouncedOn } from "../run/full-announced.js";
import { type Announced, announcedOn, elsewhereOf } from "../run/log-announced.js";
import { rcpt } from "./__fixtures__/records.js";
import { diffEvidence } from "./evidence.js";
import { computeLifecycle } from "./lifecycle.js";

// One burst behaviour whichever chain reads a repeat first. The hourly checks and the full scan each keep their own
// board; each reads what the other told (the full scan the hourly boards, an hourly check the full scan's newest board).
// A repeat after the row was told is CHANGED and told once, on the row that keeps its id, its first burst and its count,
// even when the run's own read does not hold the first burst (a read stopped by its page budget keeps the newest
// calls: the install's own secret reader makes about two hundred GetSecretValue calls in two hours).

const MIN = 60_000;
const at = (iso: string, ms: number): IsoDateTime => new Date(Date.parse(iso) + ms).toISOString() as IsoDateTime;
const sec = (iso: string): string => `${iso.slice(0, 19)}Z`;
const receipts = [rcpt({ collector: "cloudtrail-events", status: "OK" })];
const diff = diffEvidence({ current: [], baseline: [], receipts });

interface Case {
  name: string;
  rule: Rule;
  burst: (offsetMs: number) => EventRecord[];
  // One sweep longer than the burst window: a call every twenty seconds for about ten minutes or more.
  sweep: () => EventRecord[];
  estate: (events: EventRecord[]) => RuleCtxInput;
  pick: (fs: readonly Finding[]) => Finding[];
  // The names whose read stopping at its page budget caps the rule's read.
  capped: readonly string[];
}

let sweep = 0;
const CASES: readonly Case[] = [
  {
    name: "V-018 secret burst",
    rule: V018,
    // The bench sweeps fresh secrets each run.
    burst: (offset) => {
      sweep += 1;
      return Array.from({ length: 12 }, (_, i) =>
        call("secretsmanager", "GetSecretValue", {
          time: at("2026-09-08T01:00:00Z", offset + i * 1_000),
          resource_h: secretH(sweep * 100 + i),
        }),
      );
    },
    sweep: () => {
      sweep += 1;
      return Array.from({ length: 30 }, (_, i) =>
        call("secretsmanager", "GetSecretValue", {
          time: at("2026-09-08T01:00:00Z", i * 20_000),
          resource_h: secretH(sweep * 100 + i),
        }),
      );
    },
    estate: (events) => baseInput({ events, run: { run_id: "01J9Q0AAAAAAAAAAAAAAAAAAAA", hub_account: ACCOUNT } }),
    pick: (fs) => fs.filter((f) => f.facts.code === "SECRET_BURST"),
    capped: ["GetSecretValue"],
  },
  {
    name: "V-043 enumeration burst",
    rule: V043,
    burst: (offset) => burstEvents(BURST_NAMES, 5).map((e) => ({ ...e, time: at(e.time, offset - 3 * 60 * MIN) })),
    sweep: () =>
      burstEvents([...BURST_NAMES, ...BURST_NAMES, ...BURST_NAMES], 20).map((e) => ({
        ...e,
        time: at(e.time, -3 * 60 * MIN),
      })),
    estate: (events) => dayZeroEstate(events),
    pick: (fs) => fs.filter((f) => f.facts.check === "ENUMERATION_BURST"),
    capped: [EVENT_FAMILIES.iam_recon[0] as string],
  },
];

describe.each(CASES)("a repeated burst read first by either chain: $name", (c) => {
  // One run: the rule reads the board its chain keeps and what the other chain told; the lifecycle the same.
  function run(
    now: IsoDateTime,
    events: EventRecord[],
    board: readonly Finding[],
    told: Announced,
    capped = false,
  ): { findings: Finding[]; counts: { NEW: number; CHANGED: number } } {
    const input = c.estate(events);
    const ctx: RuleCtx = buildRuleCtx(
      RuleCtxInput.parse({
        ...input,
        history: { baseline: [...board], resolved: [], elsewhere: elsewhereOf(told) },
      }),
    );
    const read = capped
      ? {
          ...ctx,
          coverage: {
            ...ctx.coverage,
            eventFamilies: () =>
              c.capped.map((name) => ({
                family: "iam_recon" as const,
                status: "PARTIAL" as const,
                names: [{ name, pages: 4, rows: 200, exhausted: false, stop: "PageBudget" as const }],
              })),
          },
        }
      : ctx;
    const out = runEngine([c.rule], read, "detect");
    expect(out.errors).toEqual([]);
    const lived = computeLifecycle({
      now,
      current: c.pick(out.findings),
      baseline: [...board],
      diff,
      receipts,
      announced: told,
    });
    for (const f of lived.findings) expect(Finding.safeParse(f).error?.issues ?? []).toEqual([]);
    return lived;
  }
  const start = (events: EventRecord[]) => (events[0] as EventRecord).time;
  const past = (events: EventRecord[], ms: number) => at((events.at(-1) as EventRecord).time, ms);
  const NONE: Announced = new Map();
  const bursts = (f: Finding | undefined) => {
    const { bursts: n, first_burst_at, last_burst_at, announced_burst_at } = f?.facts ?? {};
    return { bursts: n, first_burst_at, last_burst_at, announced_burst_at };
  };

  it("an hourly check files burst 1 and the full scan, whose read holds only burst 2, is the first to read it", () => {
    const b1 = c.burst(0);
    const b2 = c.burst(100 * MIN);
    const h1 = run(past(b1, 30 * MIN), b1, [], NONE);
    const filed = h1.findings[0] as Finding;
    expect(filed).toMatchObject({ state: "NEW" });

    // The full scan's own board never held the row; its read of the names kept only the newest calls.
    const full = run(past(b2, 20 * MIN), b2, [], announcedOn([h1.findings]), true);
    const row = full.findings[0] as Finding;
    expect(row).toMatchObject({ finding_id: filed.finding_id, first_seen: filed.first_seen, state: "CHANGED" });
    expect(bursts(row)).toEqual({
      bursts: 2,
      first_burst_at: sec(start(b1)),
      last_burst_at: sec(start(b2)),
      announced_burst_at: sec(start(b2)),
    });
    expect(row.change).toEqual([
      expect.objectContaining({ path: "facts.last_burst_at", from: sec(start(b1)), to: sec(start(b2)) }),
    ]);
    expect(row.evidence.map((e) => e.ref).every((ref) => b2.some((e) => e.tid === ref))).toBe(true);
    expect(full.counts).toMatchObject({ NEW: 0, CHANGED: 1 });

    // The next hourly check reads the same repeat: told once, by the full scan, and the row keeps its count.
    const h2 = run(past(b2, 50 * MIN), [...b1, ...b2], h1.findings, fullAnnouncedOn(full.findings));
    expect(h2.findings[0]).toMatchObject({ finding_id: filed.finding_id, first_seen: filed.first_seen });
    expect(h2.findings[0]?.state).toBe("PERSISTING");
    expect(bursts(h2.findings[0])).toEqual(bursts(row));
    expect(h2.counts).toMatchObject({ NEW: 0, CHANGED: 0 });
    // Its read too may keep only the newest calls.
    const h2capped = run(past(b2, 50 * MIN), b2, h1.findings, fullAnnouncedOn(full.findings), true);
    expect(h2capped.findings[0]?.state).toBe("PERSISTING");
    expect(bursts(h2capped.findings[0])).toEqual(bursts(row));
  });

  it("the same order with a full read that holds both bursts: changed, told once", () => {
    const b1 = c.burst(0);
    const b2 = c.burst(100 * MIN);
    const h1 = run(past(b1, 30 * MIN), b1, [], NONE);
    const full = run(past(b2, 20 * MIN), [...b1, ...b2], [], announcedOn([h1.findings]));
    expect(full.findings[0]).toMatchObject({ finding_id: h1.findings[0]?.finding_id, state: "CHANGED" });
    expect(bursts(full.findings[0])).toMatchObject({ bursts: 2, first_burst_at: sec(start(b1)) });
    const h2 = run(past(b2, 50 * MIN), [...b1, ...b2], h1.findings, fullAnnouncedOn(full.findings));
    expect(h2.findings[0]?.state).toBe("PERSISTING");
    expect(h2.counts).toMatchObject({ NEW: 0, CHANGED: 0 });
  });

  it("the reverse order: the full scan files burst 1, an hourly check is the first to read burst 2", () => {
    const b1 = c.burst(0);
    const b2 = c.burst(100 * MIN);
    const full = run(past(b1, 20 * MIN), b1, [], NONE);
    const filed = full.findings[0] as Finding;
    expect(filed.state).toBe("NEW");

    // An hourly check that reads only burst 1 again: the full scan told it; not new again.
    const h0 = run(past(b1, 50 * MIN), b1, [], fullAnnouncedOn(full.findings));
    expect(h0.findings[0]).toMatchObject({ finding_id: filed.finding_id, first_seen: filed.first_seen });
    expect(h0.findings[0]?.state).toBe("PERSISTING");
    expect(h0.counts).toMatchObject({ NEW: 0, CHANGED: 0 });

    // The hourly check that reads burst 2 first, its own board holding no row of it: changed, never new.
    const h1 = run(past(b2, 30 * MIN), b2, [], fullAnnouncedOn(full.findings), true);
    const row = h1.findings[0] as Finding;
    expect(row).toMatchObject({ finding_id: filed.finding_id, first_seen: filed.first_seen, state: "CHANGED" });
    expect(bursts(row)).toEqual({
      bursts: 2,
      first_burst_at: sec(start(b1)),
      last_burst_at: sec(start(b2)),
      announced_burst_at: sec(start(b2)),
    });
    expect(h1.counts).toMatchObject({ NEW: 0, CHANGED: 1 });

    // The next full scan reads both, on its own board's older row: the hourly check told it.
    const next = run(past(b2, 90 * MIN), [...b1, ...b2], full.findings, announcedOn([h1.findings]));
    expect(next.findings[0]?.state).toBe("PERSISTING");
    expect(bursts(next.findings[0])).toEqual(bursts(row));
  });

  it("three bursts across the chains: each repeat told once, the count and the first burst kept", () => {
    const b1 = c.burst(0);
    const b2 = c.burst(100 * MIN);
    const b3 = c.burst(200 * MIN);
    const h1 = run(past(b1, 30 * MIN), b1, [], NONE);
    const full = run(past(b2, 20 * MIN), b2, [], announcedOn([h1.findings]), true);
    expect(full.findings[0]?.state).toBe("CHANGED");
    const h2 = run(past(b2, 50 * MIN), [...b1, ...b2], h1.findings, fullAnnouncedOn(full.findings));
    expect(h2.findings[0]?.state).toBe("PERSISTING");
    const h3 = run(past(b3, 30 * MIN), [...b2, ...b3], h2.findings, fullAnnouncedOn(full.findings), true);
    const row = h3.findings[0] as Finding;
    expect(row).toMatchObject({ finding_id: h1.findings[0]?.finding_id, state: "CHANGED" });
    expect(bursts(row)).toEqual({
      bursts: 3,
      first_burst_at: sec(start(b1)),
      last_burst_at: sec(start(b3)),
      announced_burst_at: sec(start(b3)),
    });
    expect(row.change?.[0]).toMatchObject({ from: sec(start(b2)), to: sec(start(b3)) });
    // The full scan after it reads the third burst on its own board's second-burst row: the hourly check told it.
    const next = run(past(b3, 40 * MIN), b3, full.findings, announcedOn([h1.findings, h2.findings, h3.findings]), true);
    expect(next.findings[0]?.state).toBe("PERSISTING");
    expect(bursts(next.findings[0])).toEqual(bursts(row));
  });

  it("a re-read of the same burst with no new one is not changed and not told, on either chain", () => {
    const b1 = c.burst(0);
    const h1 = run(past(b1, 30 * MIN), b1, [], NONE);
    const full = run(past(b1, 90 * MIN), b1, [], announcedOn([h1.findings]), true);
    expect(full.findings[0]?.state).toBe("PERSISTING");
    expect(bursts(full.findings[0])).toEqual(bursts(h1.findings[0]));
    const h2 = run(past(b1, 150 * MIN), b1, h1.findings, fullAnnouncedOn(full.findings));
    expect(h2.findings[0]?.state).toBe("PERSISTING");
    expect(bursts(h2.findings[0])).toEqual(bursts(h1.findings[0]));
    expect([full.counts, h2.counts]).toEqual([
      expect.objectContaining({ NEW: 0, CHANGED: 0 }),
      expect.objectContaining({ NEW: 0, CHANGED: 0 }),
    ]);
  });

  it("capped re-reads of one long sweep, each cut later inside it, keep one burst and tell nothing", () => {
    const s = c.sweep();
    const h1 = run(past(s, 10 * MIN), s, [], NONE);
    expect(h1.findings[0]?.state).toBe("NEW");
    const once = bursts(h1.findings[0]);
    expect(once).toMatchObject({ bursts: 1, first_burst_at: sec(start(s)), last_burst_at: sec(start(s)) });
    // The chains take turns, each read cut a few calls later than the one before, past the burst window at the end.
    let [hourly, full] = [h1.findings, [] as Finding[]];
    for (const [i, cut] of [4, 8, 12, 16].entries()) {
      const now = past(s, (70 + 60 * i) * MIN);
      const read = s.slice(cut);
      const r =
        i % 2 === 0
          ? run(now, read, full, announcedOn([hourly]), true)
          : run(now, read, hourly, fullAnnouncedOn(full), true);
      expect(r.findings[0]?.state, `cut at call ${cut}`).toBe("PERSISTING");
      expect(bursts(r.findings[0]), `cut at call ${cut}`).toEqual(once);
      expect(r.counts).toMatchObject({ NEW: 0, CHANGED: 0 });
      if (i % 2 === 0) full = r.findings;
      else hourly = r.findings;
    }
  });
});

describe("the count of a row two boards hold", () => {
  it("keeps the earlier first burst when the board that saw the later burst lost the first", () => {
    // A board whose read lost the first burst, then read a later one; the other board read the first.
    const cut = { bursts: 2, first: "2026-09-08T03:00:00Z", last: "2026-09-08T05:00:00Z" };
    const whole = { bursts: 2, first: "2026-09-08T01:00:00Z", last: "2026-09-08T03:00:00Z" };
    for (const [a, b] of [
      [cut, whole],
      [whole, cut],
    ] as const) {
      expect(laterPrior(a, b)).toEqual({ bursts: 2, first: "2026-09-08T01:00:00Z", last: "2026-09-08T05:00:00Z" });
    }
  });
});

describe("the finding page of a repeat an hourly check read after the full scan filed the row", () => {
  const B1 = "2026-09-08T01:00:00Z";
  const B2 = "2026-09-08T02:40:00Z";
  const row = (state: BoardFinding["state"], evidence: string[], last_burst_at?: string): BoardFinding =>
    ({
      fid: "f/burst",
      state,
      severity: "high",
      evidence,
      ...(last_burst_at === undefined ? {} : { last_burst_at }),
    }) as unknown as BoardFinding;
  const older = ["t/1", "t/2"];
  const newer = ["t/3", "t/4"];

  it("shows the hourly row that read the later burst, while it tells it and every hour after", () => {
    expect(newerHourly(row("NEW", older, B1), row("CHANGED", newer, B2))).toBe(true);
    // The next hourly check files the row again on the same burst: it still holds the later burst and the count.
    expect(newerHourly(row("NEW", older, B1), row("PERSISTING", newer, B2))).toBe(true);
    expect(newerHourly(row("CHANGED", older, B1), row("PERSISTING", newer, B2))).toBe(true);
  });

  it("keeps the full scan's row when the hourly row holds no later burst, cites the same calls or is at info", () => {
    expect(newerHourly(row("PERSISTING", older, B2), row("PERSISTING", newer, B2))).toBe(false);
    expect(newerHourly(row("PERSISTING", older, B2), row("CHANGED", newer, B1))).toBe(false);
    expect(newerHourly(row("PERSISTING", older, B1), row("PERSISTING", [...newer, "t/2"], B2))).toBe(false);
    expect(newerHourly(row("PERSISTING", older, B1), { ...row("PERSISTING", newer, B2), severity: "info" })).toBe(
      false,
    );
    // A row that counts no bursts: a newer hourly read on other calls does not displace a row told at severity.
    expect(newerHourly(row("PERSISTING", older), row("PERSISTING", newer))).toBe(false);
  });
});

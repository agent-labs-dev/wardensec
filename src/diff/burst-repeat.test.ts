import { describe, expect, it } from "vitest";
import { eventWindow } from "../collectors/aws/cloudtrail-events.js";
import { type BoardFinding, newerHourly } from "../console/pages/findings.js";
import { EVENT_FAMILIES, type EventRecord, Finding, type IsoDateTime } from "../model/index.js";
import { applyClassAcceptances } from "../policy/bind.js";
import { ACCOUNT, baseInput, NOW } from "../rules/__fixtures__/estate.js";
import { call, secretH } from "../rules/__fixtures__/V-018.js";
import { BURST_NAMES, burstEvents, type DAVE_H, dayZeroEstate } from "../rules/__fixtures__/V-043.js";
import { V018 } from "../rules/core/V-018.js";
import { BURST_WINDOW_MINUTES, V043 } from "../rules/core/V-043.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import { laterPrior } from "../rules/shared/bursts.js";
import type { Rule, RuleCtx } from "../rules/types.js";
import { fullAnnouncedOn } from "../run/full-announced.js";
import { type Announced, announcedOn, elsewhereOf } from "../run/log-announced.js";
import { rcpt } from "./__fixtures__/records.js";
import { diffEvidence } from "./evidence.js";
import { computeLifecycle, type LifecycleInput, REPEAT_NOTICE_MS, untold } from "./lifecycle.js";

// A later burst by the same principal is the open finding seen again: one row that keeps its id and first sight, counts
// the bursts, cites the latest and names when the first began; told again once, never as new, on the hourly checks, and
// the same row on a full scan that reads both.

const MIN = 60_000;
const at = (iso: string, ms: number): IsoDateTime => new Date(Date.parse(iso) + ms).toISOString() as IsoDateTime;
const sec = (iso: string): string => `${iso.slice(0, 19)}Z`;
const receipts = [rcpt({ collector: "cloudtrail-events", status: "OK" })];
const diff = diffEvidence({ current: [], baseline: [], receipts });

function engine(rule: Rule, input: RuleCtxInput, capped?: readonly string[]): Finding[] {
  const ctx: RuleCtx = buildRuleCtx(RuleCtxInput.parse(input));
  const read =
    capped === undefined
      ? ctx
      : {
          ...ctx,
          coverage: {
            ...ctx.coverage,
            eventFamilies: () =>
              capped.map((name) => ({
                family: "iam_recon" as const,
                status: "PARTIAL" as const,
                names: [{ name, pages: 5, rows: 250, exhausted: false, stop: "PageBudget" as const }],
              })),
          },
        };
  const out = runEngine([rule], read, "detect");
  expect(out.errors).toEqual([]);
  return out.findings;
}

function check(now: IsoDateTime, current: readonly Finding[], over: Partial<LifecycleInput> = {}) {
  const out = computeLifecycle({ now, current, baseline: [], diff, receipts, ...over });
  for (const f of out.findings) expect(Finding.safeParse(f).error?.issues ?? [], JSON.stringify(f.facts)).toEqual([]);
  return out;
}

// What a row says to its reader, without the run's own time.
const row = (f: Finding | undefined) => ({
  finding_id: f?.finding_id,
  first_seen: f?.first_seen,
  facts: f?.facts,
  evidence: f?.evidence.map((e) => e.ref),
});

interface Case {
  name: string;
  rule: Rule;
  burst: (offsetMs: number, principal?: string) => EventRecord[];
  estate: (events: EventRecord[]) => RuleCtxInput;
  pick: (fs: readonly Finding[]) => Finding[];
  windowMs: number;
  // The names whose read stopping at its page budget caps the rule's read.
  capped: readonly string[];
}

const V043_CASE: Case = {
  name: "V-043 enumeration burst",
  rule: V043,
  burst: (offset, principal) =>
    burstEvents(BURST_NAMES, 5, principal === undefined ? {} : { principal_h: principal as typeof DAVE_H }).map(
      (e) => ({ ...e, time: at(e.time, offset) }),
    ),
  estate: (events) => dayZeroEstate(events),
  pick: (fs) => fs.filter((f) => f.facts.check === "ENUMERATION_BURST"),
  windowMs: BURST_WINDOW_MINUTES * MIN,
  capped: [EVENT_FAMILIES.iam_recon[0] as string],
};

// The bench sweeps fresh secrets each run: run n reads secrets n*100 .. n*100+11.
let sweep = 0;
const V018_CASE: Case = {
  name: "V-018 secret burst",
  rule: V018,
  burst: (offset, principal) => {
    sweep += 1;
    return Array.from({ length: 12 }, (_, i) =>
      call("secretsmanager", "GetSecretValue", {
        time: at("2026-09-08T03:00:00Z", offset + i * 3_000),
        resource_h: secretH(sweep * 100 + i),
        ...(principal === undefined ? {} : { principal_h: principal as ReturnType<typeof secretH> }),
      }),
    );
  },
  estate: (events) => baseInput({ events, run: { run_id: "01J9Q0AAAAAAAAAAAAAAAAAAAA", hub_account: ACCOUNT } }),
  pick: (fs) => fs.filter((f) => f.facts.code === "SECRET_BURST"),
  windowMs: 5 * MIN,
  capped: ["GetSecretValue"],
};

// The rule reads the board the check keeps, as a check does, and the install's watch start when the run knows it.
function findIn(
  c: Case,
  events: EventRecord[],
  capped?: readonly string[],
  board: readonly Finding[] = [],
  watched?: IsoDateTime,
  elsewhere: Announced = new Map(),
): Finding[] {
  const input = c.estate(events);
  const run = watched === undefined ? input.run : { ...input.run, watching_since: watched };
  const history = { baseline: [...board], resolved: [], elsewhere: elsewhereOf(elsewhere) };
  return c.pick(engine(c.rule, { ...input, run, history }, capped));
}

describe.each([V043_CASE, V018_CASE])("a repeated burst by one principal: $name", (c) => {
  const find = (events: EventRecord[], capped?: readonly string[], board: readonly Finding[] = []) =>
    findIn(c, events, capped, board);

  it("two bursts ninety minutes apart, read by two hourly checks: one row, seen again once, never new", () => {
    const first = c.burst(0);
    const second = c.burst(90 * MIN);
    const b1 = (first[0] as EventRecord).time;
    const b2 = (second[0] as EventRecord).time;
    const T1 = at(b1, 30 * MIN);
    const T2 = at(b2, 30 * MIN);

    const h1 = check(T1, find(first));
    const filed = h1.findings[0] as Finding;
    expect(h1.findings).toHaveLength(1);
    expect(filed.state).toBe("NEW");
    expect(filed.facts).toMatchObject({ bursts: 1, first_burst_at: sec(b1), last_burst_at: sec(b1) });

    const h2 = check(T2, find([...first, ...second], undefined, h1.findings), { baseline: h1.findings });
    expect(h2.findings).toHaveLength(1);
    const again = h2.findings[0] as Finding;
    expect(again).toMatchObject({ finding_id: filed.finding_id, first_seen: T1, last_seen: T2, state: "CHANGED" });
    expect(again.facts).toMatchObject({
      bursts: 2,
      first_burst_at: sec(b1),
      last_burst_at: sec(b2),
      announced_burst_at: sec(b2),
    });
    expect(again.change).toEqual([
      expect.objectContaining({ path: "facts.last_burst_at", from: sec(b1), to: sec(b2) }),
    ]);
    expect(again.evidence.map((e) => e.ref).sort()).toEqual(second.map((e) => e.tid).sort());
    expect(h2.counts).toMatchObject({ NEW: 0, CHANGED: 1 });

    // The next hourly check reads the same two bursts: open, told once.
    const h3 = check(at(T2, 60 * MIN), find([...first, ...second], undefined, h2.findings), {
      baseline: h2.findings,
    });
    expect(h3.findings[0]).toMatchObject({ finding_id: filed.finding_id, state: "PERSISTING", first_seen: T1 });
    expect(row(h3.findings[0]).facts).toEqual(again.facts);

    // A full scan that reads both bursts, after the hourly checks announced them: the same row, never new.
    const announced = new Map([
      [filed.fingerprint, { first_seen: T1, announced_burst_at: again.facts.announced_burst_at as string }],
    ]);
    const full = check(at(T2, 10 * MIN), find([...first, ...second]), { announced });
    expect(full.findings[0]?.state).toBe("PERSISTING");
    expect(row(full.findings[0])).toEqual(row(again));
    expect(full.counts.NEW).toBe(0);
    // Its own older board told of the first burst only: the log profile tells the repeat, the full scan does not.
    const fullAgain = check(at(T2, 10 * MIN), find([...first, ...second], undefined, h1.findings), {
      announced,
      baseline: h1.findings,
    });
    expect(fullAgain.findings[0]?.state).toBe("PERSISTING");
    expect(row(fullAgain.findings[0])).toEqual(row(again));
  });

  it("a burst within the hour after the last one told is on the row, but not told again", () => {
    const first = c.burst(0);
    const second = c.burst(30 * MIN);
    const third = c.burst(30 * MIN + REPEAT_NOTICE_MS + MIN);
    const T = (events: EventRecord[]) => at((events.at(-1) as EventRecord).time, 10 * MIN);
    const h1 = check(T(first), find(first));
    const h2 = check(T(second), find([...first, ...second], undefined, h1.findings), { baseline: h1.findings });
    expect(h2.findings[0]?.state).toBe("PERSISTING");
    expect(h2.findings[0]?.facts).toMatchObject({ bursts: 2, last_burst_at: sec((second[0] as EventRecord).time) });
    expect(h2.findings[0]?.evidence.map((e) => e.ref).sort()).toEqual(second.map((e) => e.tid).sort());
    // More than an hour after the burst told about, though not after the latest: told again.
    const h3 = check(T(third), find([...first, ...second, ...third], undefined, h2.findings), {
      baseline: h2.findings,
    });
    expect(h3.findings[0]).toMatchObject({ state: "CHANGED", facts: { bursts: 3 } });
    expect(h3.findings[0]?.change?.[0]).toMatchObject({ from: sec((first[0] as EventRecord).time) });
  });

  it("a third and a fourth return by a principal with an open row stay on it: four returns are no schedule", () => {
    const runs = [0, 90, 180, 270].map((m) => c.burst(m * MIN));
    let board: Finding[] = [];
    let seen: EventRecord[] = [];
    const states: string[] = [];
    for (const r of runs) {
      seen = [...seen, ...r];
      const out = check(at((r.at(-1) as EventRecord).time, 10 * MIN), find(seen, undefined, board), {
        baseline: board,
      });
      expect(out.findings).toHaveLength(1);
      states.push(out.findings[0]?.state as string);
      board = out.findings;
    }
    expect(states).toEqual(["NEW", "CHANGED", "CHANGED", "CHANGED"]);
    expect(board[0]?.facts).toMatchObject({
      bursts: 4,
      first_burst_at: sec(((runs[0] as EventRecord[])[0] as EventRecord).time),
    });
  });

  it("keeps the count and the first burst's time when the first burst ages out of the read window", () => {
    const first = c.burst(0);
    const second = c.burst(90 * MIN);
    const h1 = check(at((first[0] as EventRecord).time, 30 * MIN), find(first));
    const h2 = check(
      at((second[0] as EventRecord).time, 30 * MIN),
      find([...first, ...second], undefined, h1.findings),
      {
        baseline: h1.findings,
      },
    );
    // A later check reads only the second burst: the board's open row still counts both and names the first.
    const later = check(at((second[0] as EventRecord).time, 120 * MIN), find(second, undefined, h2.findings), {
      baseline: h2.findings,
    });
    expect(later.findings[0]?.state).toBe("PERSISTING");
    expect(later.findings[0]?.facts).toEqual(h2.findings[0]?.facts);
  });

  it("a run already under way when the read window opens is the board's latest burst going on, never told again", () => {
    const windowFrom = Date.parse(eventWindow(NOW as IsoDateTime).from);
    const edge = c.burst(0).map((e, i) => ({ ...e, time: new Date(windowFrom + 60_000 + i * 5_000).toISOString() }));
    const begun = sec(new Date(windowFrom - 30 * MIN).toISOString());
    const [fresh] = find(edge);
    const open = {
      ...(fresh as Finding),
      facts: { ...fresh?.facts, bursts: 1, first_burst_at: begun, last_burst_at: begun },
    };
    const out = check(at(NOW, MIN), find(edge, undefined, [open]), { baseline: [open] });
    expect(out.findings[0]?.state).toBe("PERSISTING");
    expect(out.findings[0]?.facts).toMatchObject({ bursts: 1, first_burst_at: begun, last_burst_at: begun });
    // Without the board's row, the run is the first sight: dated where the read began.
    expect(fresh?.facts.first_burst_at).toBe(sec((edge[0] as EventRecord).time));
  });

  it("an open row from before bursts were counted is told of the next burst more than an hour after it was filed", () => {
    const first = c.burst(0);
    const second = c.burst(90 * MIN);
    const T1 = at((first[0] as EventRecord).time, 10 * MIN);
    const h1 = check(T1, find(first));
    const {
      bursts: _b,
      first_burst_at: _f,
      last_burst_at: _l,
      announced_burst_at: _a,
      ...older
    } = (h1.findings[0] as Finding).facts as Record<string, unknown>;
    const legacy = { ...(h1.findings[0] as Finding), facts: older as Finding["facts"] };
    const out = check(at((second[0] as EventRecord).time, 10 * MIN), find([...first, ...second], undefined, [legacy]), {
      baseline: [legacy],
    });
    expect(out.findings[0]).toMatchObject({ state: "CHANGED", first_seen: T1 });
  });

  it("an accepted class holds across checks that see no new burst, and a new burst leaves it", () => {
    const first = c.burst(0);
    const second = c.burst(90 * MIN);
    const h1 = check(at((first[0] as EventRecord).time, 10 * MIN), find(first));
    const h2 = check(at((first[0] as EventRecord).time, 70 * MIN), find(first, undefined, h1.findings), {
      baseline: h1.findings,
    });
    const filed = h1.findings[0] as Finding;
    const k = {
      id: "K-1",
      rule_id: filed.rule_id,
      facts: filed.facts,
      max_severity: "critical" as const,
      expires: at(NOW, 86_400_000),
    };
    expect(applyClassAcceptances(h2.findings, [k], NOW as IsoDateTime).applied).toBe(1);
    const h3 = check(
      at((second[0] as EventRecord).time, 10 * MIN),
      find([...first, ...second], undefined, h2.findings),
      {
        baseline: h2.findings,
      },
    );
    expect(applyClassAcceptances(h3.findings, [k], NOW as IsoDateTime).applied).toBe(0);
  });

  it("two principals: two rows, each its own", () => {
    const OTHER = secretH(7777);
    const fs = find([...c.burst(0), ...c.burst(90 * MIN, OTHER)]);
    expect(fs).toHaveLength(2);
    expect(new Set(fs.map((f) => f.finding_id)).size).toBe(2);
    for (const f of fs) expect(f.facts.bursts).toBe(1);
  });

  it("a second run of calls inside the burst window of the first stays one burst", () => {
    const first = c.burst(0);
    const last = Date.parse((first.at(-1) as EventRecord).time) - Date.parse((first[0] as EventRecord).time);
    const close = c.burst(last + c.windowMs);
    const [one] = find([...first, ...close]);
    expect(one?.facts).toMatchObject({ bursts: 1, first_burst_at: sec((first[0] as EventRecord).time) });
    // A second later than the window: a burst of its own.
    const apart = c.burst(last + c.windowMs + 1_000);
    expect(find([...first, ...apart])[0]?.facts.bursts).toBe(2);
  });
});

describe.each([V043_CASE, V018_CASE])("a burst after the install first watched, on a baseline row: $name", (c) => {
  const find = (events: EventRecord[], board: readonly Finding[] = [], watched?: IsoDateTime) =>
    findIn(c, events, undefined, board, watched);
  const start = (events: EventRecord[]) => (events[0] as EventRecord).time;
  // The rule's own severity for a burst it files with nothing on the board.
  const own = (events: EventRecord[]) =>
    (check(at(start(events), 30 * MIN), find(events)).findings[0] as Finding).severity;

  // An hourly chain begun after the full scan: its first check enters the earlier burst as baseline, its second keeps
  // it, and the check after the later burst reads both.
  function hourly(before: EventRecord[], after: EventRecord[], watched?: IsoDateTime) {
    const G = at(start(before), 60 * MIN);
    const w = watched === undefined ? {} : { watching_since: watched };
    const h0 = check(at(G, 30 * MIN), find(before, [], watched), { baseline: null, ...w });
    const h1 = check(at(G, 90 * MIN), find(before, h0.findings, watched), { baseline: h0.findings, ...w });
    const h = check(at(start(after), 30 * MIN), find([...before, ...after], h1.findings, watched), {
      baseline: h1.findings,
      ...w,
    });
    return { h0, h1, h };
  }
  // The row as the console's board holds it.
  const onBoard = (f: Finding | undefined): BoardFinding =>
    ({
      fid: "f/burst",
      state: f?.state,
      severity: f?.severity.assigned,
      evidence: (f?.evidence ?? []).slice(0, 12).map((e) => e.ref),
    }) as unknown as BoardFinding;
  const last = (events: EventRecord[]) => (events.at(-1) as EventRecord).time;

  it("one burst before and one after, read by an hourly check: one row, not baseline, the rule's severity, new once", () => {
    const before = c.burst(0);
    const after = c.burst(180 * MIN);
    const G = at(start(before), 60 * MIN);
    for (const watched of [undefined, G]) {
      const { h0, h1, h } = hourly(before, after, watched);
      expect(h0.findings[0]?.state).toBe("BASELINE");
      expect(h1.findings[0]?.state).toBe("PERSISTING");
      expect(h.findings).toHaveLength(1);
      const row = h.findings[0] as Finding;
      expect(row).toMatchObject({ finding_id: h0.findings[0]?.finding_id, state: "NEW" });
      expect(row.severity).toEqual(own(after));
      expect(row.severity.assigned).not.toBe("info");
      expect(row.evidence.map((e) => e.ref).sort()).toEqual(after.map((e) => e.tid).sort());
      expect(row.facts).toMatchObject({
        bursts: 2,
        first_burst_at: sec(start(before)),
        last_burst_at: sec(start(after)),
        announced_burst_at: sec(start(after)),
      });
      expect(h.counts).toMatchObject({ NEW: 1, CHANGED: 0 });
      // Told once: the next check reads the same two bursts.
      const next = check(at(start(after), 90 * MIN), find([...before, ...after], h.findings, watched), {
        baseline: h.findings,
      });
      expect(next.findings[0]).toMatchObject({ finding_id: row.finding_id, state: "PERSISTING" });
      expect(next.counts.NEW).toBe(0);
    }
  });

  it("a burst after the watch began is new even within the hour of the baseline burst", () => {
    const before = c.burst(0);
    const after = c.burst(40 * MIN);
    const G = at(start(before), 10 * MIN);
    const h0 = check(at(G, 5 * MIN), find(before, [], G), { baseline: null });
    const h = check(at(start(after), 20 * MIN), find([...before, ...after], h0.findings, G), {
      baseline: h0.findings,
    });
    expect(h.findings[0]).toMatchObject({ finding_id: h0.findings[0]?.finding_id, state: "NEW" });
    expect(h.findings[0]?.evidence.map((e) => e.ref).sort()).toEqual(after.map((e) => e.tid).sort());
  });

  it("both bursts before the install first watched: one baseline row at info, never told", () => {
    const first = c.burst(0);
    const second = c.burst(90 * MIN);
    const G = at(start(second), 60 * MIN);
    const boot = check(G, find([...first, ...second], [], G), { baseline: null });
    expect(boot.findings).toHaveLength(1);
    const row = boot.findings[0] as Finding;
    expect(row).toMatchObject({ state: "BASELINE", facts: { before_install: true, bursts: 2 } });
    expect(row.severity.assigned).toBe("info");
    expect(row.facts.announced_burst_at).toBeUndefined();
    const later = check(at(G, 60 * MIN), find([...first, ...second], boot.findings, G), { baseline: boot.findings });
    expect(later.findings[0]).toMatchObject({ finding_id: row.finding_id, state: "PERSISTING" });
    expect(later.findings[0]?.severity.assigned).toBe("info");
    expect(later.counts).toMatchObject({ NEW: 0, CHANGED: 0 });
    // A board that held only the first: the second, read later, is still from before the watch and is not told.
    const part = check(G, find(first, [], G), { baseline: null });
    const more = check(at(G, 60 * MIN), find([...first, ...second], part.findings, G), { baseline: part.findings });
    expect(more.findings[0]).toMatchObject({ state: "PERSISTING", facts: { bursts: 2 } });
    expect(more.counts).toMatchObject({ NEW: 0, CHANGED: 0 });
    // A burst from before the watch that a later check is the first to read is history too, never news.
    const late = check(at(G, 60 * MIN), find([...first, ...second], [], G), { baseline: [] });
    expect(late.findings[0]).toMatchObject({ state: "BASELINE", facts: { before_install: true } });
    expect(late.counts.NEW).toBe(0);
  });

  it("a third burst more than an hour after the one told is told again once, as changed", () => {
    const before = c.burst(0);
    const after = c.burst(180 * MIN);
    const third = c.burst(270 * MIN);
    const { h0, h1, h } = hourly(before, after);
    const out = check(at(start(third), 10 * MIN), find([...before, ...after, ...third], h.findings), {
      baseline: h.findings,
    });
    const states = [h0, h1, h, out].map((o) => o.findings[0]?.state);
    expect(states).toEqual(["BASELINE", "PERSISTING", "NEW", "CHANGED"]);
    expect(out.findings[0]).toMatchObject({ finding_id: h0.findings[0]?.finding_id, facts: { bursts: 3 } });
    expect(out.findings[0]?.change?.[0]).toMatchObject({ from: sec(start(after)), to: sec(start(third)) });
    expect(out.counts.NEW).toBe(0);
  });

  it("a full scan that reads both bursts gives the hourly check's row and is never new again", () => {
    const before = c.burst(0);
    const after = c.burst(180 * MIN);
    const G = at(start(before), 60 * MIN);
    // The full scan's own first run entered the earlier burst as baseline, at info.
    const boot = check(G, find(before, [], G), { baseline: null });
    expect(boot.findings[0]).toMatchObject({ state: "BASELINE" });
    expect(boot.findings[0]?.severity.assigned).toBe("info");
    const told = hourly(before, after).h.findings[0] as Finding;
    const announced = new Map([
      [told.fingerprint, { first_seen: told.first_seen, announced_burst_at: told.facts.announced_burst_at as string }],
    ]);
    const full = check(at(start(after), 60 * MIN), find([...before, ...after], boot.findings, G), {
      baseline: boot.findings,
      announced,
    });
    expect(full.findings[0]).toMatchObject({
      finding_id: told.finding_id,
      state: "PERSISTING",
      severity: told.severity,
    });
    expect(row(full.findings[0]).evidence).toEqual(row(told).evidence);
    const burst = (f: Finding | undefined) => {
      const { bursts, first_burst_at, last_burst_at, announced_burst_at } = f?.facts ?? {};
      return { bursts, first_burst_at, last_burst_at, announced_burst_at };
    };
    expect(burst(full.findings[0])).toEqual(burst(told));
    expect(full.counts.NEW).toBe(0);
    // The hourly boards told of no burst of it (log-announced.ts reads a row never told as announcing nothing): the
    // full scan is the first to tell, once.
    const first = check(at(start(after), 60 * MIN), find([...before, ...after], boot.findings, G), {
      baseline: boot.findings,
      announced: new Map(),
    });
    expect(first.findings[0]).toMatchObject({ finding_id: told.finding_id, state: "NEW" });
  });

  it("two principals with baseline rows, one of them listing again after the watch began: two rows, each its own", () => {
    const OTHER = secretH(8888);
    const before = [...c.burst(0), ...c.burst(0, OTHER)].sort((a, b) => (a.time < b.time ? -1 : 1));
    const after = c.burst(180 * MIN);
    const { h0, h } = hourly(before, after);
    expect(h0.findings).toHaveLength(2);
    expect(h.findings).toHaveLength(2);
    const again = h.findings.find((f) => f.facts.bursts === 2);
    const still = h.findings.find((f) => f.finding_id !== again?.finding_id);
    expect(again?.state).toBe("NEW");
    expect(again?.evidence.map((e) => e.ref).sort()).toEqual(after.map((e) => e.tid).sort());
    expect(still).toMatchObject({ state: "PERSISTING", facts: { bursts: 1 } });
    expect(h.counts).toMatchObject({ NEW: 1, CHANGED: 0 });
  });

  it("the full scan's second run keeps the baseline row at info, and the console shows the hourly row of a later burst", () => {
    const before = c.burst(0);
    const after = c.burst(13 * 60 * MIN);
    const G = at(start(before), 60 * MIN);
    const full = { watching_since: G, announced: new Map() };
    const boot = check(G, find(before, [], G), { baseline: null, ...full });
    const day2 = check(at(G, 10 * 60 * MIN), find(before, boot.findings, G), { baseline: boot.findings, ...full });
    const held = day2.findings[0] as Finding;
    expect(held).toMatchObject({ finding_id: boot.findings[0]?.finding_id, state: "PERSISTING" });
    expect(held.severity.assigned).toBe("info");
    expect(untold(held)).toBe(true);
    for (const watched of [undefined, G]) {
      const raised = hourly(before, after, watched).h.findings[0] as Finding;
      expect(raised).toMatchObject({ finding_id: held.finding_id, state: "NEW" });
      expect(newerHourly(onBoard(held), onBoard(raised))).toBe(true);
    }
    // A row told at the rule's own severity for a burst after the watch start stands over the hourly row.
    const told = hourly(before, c.burst(3 * 60 * MIN)).h.findings[0] as Finding;
    const persisting = { ...told, state: "PERSISTING" as const };
    expect(newerHourly(onBoard(persisting), onBoard(hourly(before, after).h.findings[0]))).toBe(false);
  });

  it("an hourly re-read of the burst before the watch start, on other calls, does not outrank the full scan's row", () => {
    const before = c.burst(0);
    const G = at(start(before), 60 * MIN);
    const full = { watching_since: G, announced: new Map() };
    const boot = check(G, find(before, [], G), { baseline: null, ...full });
    const day2 = check(at(G, 10 * 60 * MIN), find(before, boot.findings, G), { baseline: boot.findings, ...full });
    // An hourly chain that knows the watch start files the re-read at info; one that does not, at the rule's severity.
    for (const watched of [G, undefined]) {
      const w = watched === undefined ? {} : { watching_since: watched };
      const h0 = check(at(G, 30 * MIN), find(before, [], watched), { baseline: null, ...w });
      // A read cut by its page budget, and a read window that has slid past the burst's first call.
      for (const capped of [c.capped, undefined]) {
        const again = findIn(c, before.slice(1), capped, h0.findings, watched);
        const reread = check(at(G, 90 * MIN), again, { baseline: h0.findings, ...w }).findings[0] as Finding;
        expect(reread).toMatchObject({ finding_id: h0.findings[0]?.finding_id, state: "PERSISTING" });
        expect(untold(reread)).toBe(true);
        expect(onBoard(reread).evidence).not.toEqual(onBoard(boot.findings[0]).evidence);
        for (const held of [boot.findings[0], day2.findings[0]]) {
          expect(newerHourly(onBoard(held), onBoard(reread))).toBe(false);
        }
      }
    }
  });

  it("a read cut by its page budget that drops the baseline burst's first call is that burst again, never new", () => {
    const before = c.burst(0);
    const T0 = at(start(before), 30 * MIN);
    const h0 = check(T0, find(before), { baseline: null });
    // No watch start on this chain: the row's own burst read again, from its second call.
    const h1 = check(at(T0, 60 * MIN), findIn(c, before.slice(1), c.capped, h0.findings), { baseline: h0.findings });
    expect(h1.findings[0]?.facts.read_capped).toBe(true);
    expect(h1.findings[0]).toMatchObject({ finding_id: h0.findings[0]?.finding_id, state: "PERSISTING" });
    expect(untold(h1.findings[0] as Finding)).toBe(true);
    expect(h1.counts).toMatchObject({ NEW: 0, CHANGED: 0 });
    // A burst of its own after it is still new.
    const after = c.burst(180 * MIN);
    const h2 = check(at(start(after), 30 * MIN), find([...before, ...after], h1.findings), { baseline: h1.findings });
    expect(h2.findings[0]).toMatchObject({ finding_id: h0.findings[0]?.finding_id, state: "NEW" });
  });

  it("a read of the baseline burst whose start moved later is that burst again unless it is a window later on other calls", () => {
    const before = c.burst(0);
    const T0 = at(start(before), 30 * MIN);
    const h0 = check(T0, find(before), { baseline: null });
    const raw = find(before)[0] as Finding;
    const other = (find(c.burst(180 * MIN))[0] as Finding).evidence;
    const read = (shiftMs: number, evidence: Finding["evidence"]) =>
      check(
        at(T0, 60 * MIN),
        [{ ...raw, evidence, facts: { ...raw.facts, last_burst_at: sec(at(start(before), shiftMs)) } }],
        {
          baseline: h0.findings,
        },
      ).findings[0]?.state;
    expect(read(2 * c.windowMs, raw.evidence)).toBe("PERSISTING");
    expect(read(c.windowMs / 2, other)).toBe("PERSISTING");
    expect(read(2 * c.windowMs, other)).toBe("NEW");
  });

  it("on an hourly chain that knows the full scan's watch start, a burst after it is new at the chain's first check", () => {
    const before = c.burst(0);
    const G = at(start(before), 60 * MIN);
    const after = c.burst(120 * MIN);
    const w = { watching_since: G };
    const first = check(at(start(after), 30 * MIN), find([...before, ...after], [], G), { baseline: null, ...w });
    expect(first.findings).toHaveLength(1);
    const row = first.findings[0] as Finding;
    expect(row).toMatchObject({
      state: "NEW",
      facts: { before_install: false, announced_burst_at: sec(start(after)) },
    });
    expect(row.severity.assigned).not.toBe("info");
    expect(row.evidence.map((e) => e.ref).sort()).toEqual(after.map((e) => e.tid).sort());
    // Only the burst before it: history at the first check, and at a later one the first check's read missed.
    const pre = check(at(G, 30 * MIN), find(before, [], G), { baseline: null, ...w });
    expect(pre.findings[0]).toMatchObject({ state: "BASELINE", facts: { before_install: true } });
    expect(pre.findings[0]?.severity.assigned).toBe("info");
    const missed = check(at(G, 30 * MIN), [], { baseline: null, ...w });
    const late = check(at(G, 90 * MIN), find(before, missed.findings, G), { baseline: missed.findings, ...w });
    expect(late.findings[0]).toMatchObject({ state: "BASELINE", facts: { before_install: true } });
    expect(late.findings[0]?.severity.assigned).toBe("info");
    expect(late.counts.NEW).toBe(0);
  });

  it("a burst that runs on across the watch start is told new once, at the rule's severity", () => {
    const before = c.burst(0);
    const span = Date.parse(last(before)) - Date.parse(start(before));
    const on = c.burst(span + 2 * MIN);
    const G = at(start(before), span + MIN);
    const full = { watching_since: G, announced: new Map() };
    const boot = check(G, find(before, [], G), { baseline: null, ...full });
    expect(boot.findings[0]).toMatchObject({ state: "BASELINE", facts: { before_install: true } });
    const next = check(at(G, 60 * MIN), find([...before, ...on], boot.findings, G), {
      baseline: boot.findings,
      ...full,
    });
    const row = next.findings[0] as Finding;
    expect(row).toMatchObject({
      finding_id: boot.findings[0]?.finding_id,
      state: "NEW",
      facts: { bursts: 1, before_install: false, announced_burst_at: sec(start(before)) },
    });
    expect(row.severity.assigned).not.toBe("info");
    const again = check(at(G, 120 * MIN), find([...before, ...on], next.findings, G), {
      baseline: next.findings,
      ...full,
    });
    expect(again.findings[0]).toMatchObject({ finding_id: row.finding_id, state: "PERSISTING" });
    expect(again.counts.NEW).toBe(0);
  });

  it("a later burst the full scan tells before any hourly check read it is not told again by the next hourly check", () => {
    // The hourly chain reads the full scan's newest board: one notice, the full scan's.
    const before = c.burst(0);
    const after = c.burst(180 * MIN);
    const G = at(start(before), 60 * MIN);
    const full = { watching_since: G, announced: new Map() };
    const boot = check(G, find(before, [], G), { baseline: null, ...full });
    const scan = check(at(start(after), 20 * MIN), find([...before, ...after], boot.findings, G), {
      baseline: boot.findings,
      ...full,
    });
    expect(scan.findings[0]).toMatchObject({ state: "NEW", facts: { announced_burst_at: sec(start(after)) } });
    const { h1 } = hourly(before, after);
    const told = fullAnnouncedOn(scan.findings);
    const h = check(
      at(start(after), 30 * MIN),
      findIn(c, [...before, ...after], undefined, h1.findings, undefined, told),
      {
        baseline: h1.findings,
        announced: told,
      },
    );
    expect(h.findings[0]).toMatchObject({ finding_id: scan.findings[0]?.finding_id, state: "PERSISTING" });
    expect(h.findings[0]?.facts).toMatchObject({ bursts: 2, announced_burst_at: sec(start(after)) });
    expect(h.counts).toMatchObject({ NEW: 0, CHANGED: 0 });
  });
});

describe("a burst whose read was capped", () => {
  it("is cited as far as it was read, and the row says the read was capped", () => {
    const events = burstEvents(BURST_NAMES, 5);
    const [whole] = V043_CASE.pick(engine(V043, dayZeroEstate(events)));
    expect(whole?.facts.read_capped).toBeUndefined();
    const [capped] = V043_CASE.pick(engine(V043, dayZeroEstate(events), [EVENT_FAMILIES.iam_recon[0] as string]));
    expect(capped?.facts).toMatchObject({ read_capped: true, bursts: 1 });
    expect(capped?.evidence.map((e) => e.ref).sort()).toEqual(events.map((e) => e.tid).sort());
    // A capped read of names the check does not read says nothing.
    const [other] = V043_CASE.pick(engine(V043, dayZeroEstate(events), ["GetSecretValue"]));
    expect(other?.facts.read_capped).toBeUndefined();
    // The secret burst the same way, over its own names.
    const reads = V018_CASE.burst(0);
    const [secret] = V018_CASE.pick(engine(V018, V018_CASE.estate(reads), ["GetSecretValue"]));
    expect(secret?.facts).toMatchObject({ read_capped: true, bursts: 1 });
    expect(V018_CASE.pick(engine(V018, V018_CASE.estate(reads), ["ListUsers"]))[0]?.facts.read_capped).toBeUndefined();
  });
});

describe("what is not a repeat, and what is", () => {
  it("an IAM lister Warden watched list without a pause for a day is a schedule, filed nothing, as before", () => {
    // Fifteen listings every four minutes for twenty hours: no gap longer than the burst window.
    const events = Array.from({ length: 300 }, (_, k) =>
      burstEvents(BURST_NAMES, 5).map((e) => ({ ...e, time: at(e.time, (k - 290) * 4 * MIN) })),
    ).flat();
    const watched = at(events[0]?.time as string, -60 * MIN);
    expect(findIn(V043_CASE, events, undefined, [], watched)).toEqual([]);
    // With no watch start known, Warden has watched none of it: filed.
    expect(V043_CASE.pick(engine(V043, dayZeroEstate(events)))).toHaveLength(1);
  });

  it("a principal that sweeps the same secrets again ninety minutes later, with the row open, is seen again", () => {
    const sweepOf = (offset: number) =>
      Array.from({ length: 12 }, (_, i) =>
        call("secretsmanager", "GetSecretValue", {
          time: at("2026-09-08T03:00:00Z", offset + i * 3_000),
          resource_h: secretH(5000 + i),
        }),
      );
    const first = sweepOf(0);
    const second = sweepOf(90 * MIN);
    const find = (events: EventRecord[], board: readonly Finding[] = []) =>
      V018_CASE.pick(engine(V018, { ...V018_CASE.estate(events), history: { baseline: [...board], resolved: [] } }));
    const h1 = check(at((first[0] as EventRecord).time, 30 * MIN), find(first));
    const h2 = check(at((second[0] as EventRecord).time, 30 * MIN), find([...first, ...second], h1.findings), {
      baseline: h1.findings,
    });
    expect(h2.findings[0]).toMatchObject({ state: "CHANGED", facts: { bursts: 2 } });
    expect(h2.findings[0]?.evidence.map((e) => e.ref).sort()).toEqual(second.map((e) => e.tid).sort());
    // With no row open, the same pair stays the schedule test it was: the earlier sweep is the one filed.
    const [cold] = find([...first, ...second]);
    expect(cold?.facts.bursts).toBe(1);
  });
});

// A lister read by an hourly check every hour from the watch start: what each check files and tells. `starts` are the
// minutes after the watch start at which a burst begins; each check reads the 25 hours before its lag.
function hourlyFrom(starts: readonly number[], hours: number) {
  const W = "2026-09-01T00:00:00.000Z" as IsoDateTime;
  const T0 = Date.parse((burstEvents()[0] as EventRecord).time);
  const runs = starts.map((m) => {
    const t = Date.parse(W) + m * MIN;
    return { t, events: burstEvents(BURST_NAMES, 5).map((e) => ({ ...e, time: at(e.time, t - T0) })) };
  });
  let board: Finding[] = [];
  const out: { hour: number; states: string[]; closed: number; told: number; facts?: Finding["facts"] }[] = [];
  for (let h = 1; h <= hours; h++) {
    const now = at(W, h * 60 * MIN);
    const to = Date.parse(now) - 15 * MIN;
    const events = runs.filter((r) => r.t >= to - 25 * 60 * MIN && r.t + 2 * MIN <= to).flatMap((r) => r.events);
    const input = dayZeroEstate(events);
    const found = V043_CASE.pick(
      engine(V043, {
        ...input,
        clock: { ...input.clock, now },
        run: { ...input.run, watching_since: W },
        history: { baseline: [...board], resolved: [] },
      }),
    );
    const res = check(now, found, { baseline: board, watching_since: W });
    out.push({
      hour: h,
      states: res.findings.map((f) => f.state),
      closed: res.closed_by_window.length,
      told: res.counts.NEW + res.counts.CHANGED,
      facts: res.findings[0]?.facts,
    });
    board = res.findings;
  }
  return out;
}

describe("a lister on a pace Warden watched, read by an hourly check every hour", () => {
  const paced = (n: number, every: number) => Array.from({ length: n }, (_, k) => 20 + every * k);
  const toldAt = (r: ReturnType<typeof hourlyFrom>) => r.filter((x) => x.told > 0).map((x) => x.hour);

  it.each([
    ["an hourly", 60, 20],
    ["a 46-minute", 46, 15],
  ])(
    "%s pace: told while the schedule is earned, then its row persists untold; a burst off the pace is told",
    (_, every, off) => {
      const steady = paced(12, every);
      const r = hourlyFrom(steady, 14);
      const sixth = Math.ceil((20 + 5 * every + 17) / 60);
      for (const x of r.filter((y) => y.hour >= sixth)) {
        expect(x.states, `hour ${x.hour}`).toEqual(["PERSISTING"]);
        expect(x.facts?.on_pace, `hour ${x.hour}`).toBe(true);
      }
      expect(r.every((x) => x.closed === 0)).toBe(true);
      expect(toldAt(r).every((h) => h < sixth)).toBe(true);
      expect(r[0]?.states).toEqual(["NEW"]);
      // An enumeration between two of its sittings, after the schedule holds: told as changed, once.
      const extra = (steady[9] as number) + off;
      const e = hourlyFrom(
        [...steady, extra].sort((a, b) => a - b),
        14,
      );
      const after = e.filter((x) => x.hour * 60 - 15 >= extra + 2);
      expect(after[0]?.states).toEqual(["CHANGED"]);
      expect(after[0]?.facts?.on_pace).toBeUndefined();
      expect(e.filter((x) => x.hour < (after[0]?.hour ?? 0))).toEqual(r.filter((x) => x.hour < (after[0]?.hour ?? 0)));
    },
  );

  it.each([
    ["a six-hourly", 360, 72],
    ["an eight-hourly", 480, 80],
  ])(
    "%s tool on a fresh install: told at each sitting until the sixth, quiet after, told when one comes off the pace",
    (_, every, hours) => {
      const steady = paced(10, every);
      const r = hourlyFrom(steady, hours);
      const seen = (m: number) => Math.ceil((m + 17) / 60);
      // NEW at its first sitting, CHANGED at the second to the fifth: the row counts what Warden watched across reads.
      expect(toldAt(r)).toEqual(steady.slice(0, 5).map(seen));
      for (const x of r.filter((y) => y.hour >= seen(steady[5] as number))) {
        expect(x.states, `hour ${x.hour}`).toEqual(["PERSISTING"]);
        expect(x.facts?.on_pace, `hour ${x.hour}`).toBe(true);
      }
      expect(r.every((x) => x.closed === 0)).toBe(true);
      // A sitting two hours after the eighth, off the pace: told once.
      const extra = (steady[7] as number) + 120;
      const e = hourlyFrom(
        [...steady, extra].sort((a, b) => a - b),
        hours,
      );
      expect(toldAt(e).filter((h) => h > seen(steady[5] as number))[0]).toBe(seen(extra));
      expect(e.find((x) => x.hour === seen(extra))?.states).toEqual(["CHANGED"]);
    },
  );

  it.each([
    ["seven", 7],
    ["ten", 10],
  ])(
    "bursts every %s minutes for three hours count as sittings, not bursts: never on the pace, told again",
    (_, every) => {
      const r = hourlyFrom(paced(Math.floor(180 / every), every), 4);
      expect(r.some((x) => x.facts?.on_pace === true)).toBe(false);
      expect(toldAt(r)).toEqual([1, 3]);
      expect(r.find((x) => x.hour === 3)?.facts?.watched_sittings).toBeLessThanOrEqual(4);
    },
  );

  it.each([
    ["one burst an hour before the watch start", [-60]],
    ["an uneven day before the watch start", [-1400, -1100, -900, -500, -300, -120]],
  ])(
    "a six-hourly tool with %s: told until its sixth watched sitting, quiet from it, told off the pace",
    (_, before) => {
      const steady = paced(10, 360);
      const r = hourlyFrom([...before, ...steady], 60);
      const seen = (m: number) => Math.ceil((m + 17) / 60);
      expect(toldAt(r)).toEqual(steady.slice(0, 5).map(seen));
      for (const x of r.filter((y) => y.hour >= seen(steady[5] as number))) {
        expect(x.states, `hour ${x.hour}`).toEqual(["PERSISTING"]);
        expect(x.facts?.on_pace, `hour ${x.hour}`).toBe(true);
      }
      const extra = (steady[6] as number) + 120;
      const e = hourlyFrom(
        [...before, ...steady, extra].sort((a, b) => a - b),
        60,
      );
      expect(toldAt(e).filter((h) => h > seen(steady[5] as number))[0]).toBe(seen(extra));
    },
  );

  it("an enumeration within an hourly pace: told at once below two thirds of the gap, else at the next sitting", () => {
    const steady = paced(14, 60);
    const at9 = steady[9] as number;
    const first = (extra: number) => {
      const r = hourlyFrom(
        [...steady, at9 + extra].sort((a, b) => a - b),
        16,
      );
      return toldAt(r).filter((h) => h > 6)[0];
    };
    // Read at the first check whose read holds it.
    expect(first(30)).toBe(Math.ceil((at9 + 30 + 17) / 60));
    // Late in the gap: steady until the next sitting falls a third of the pace after it, then told.
    expect(first(45)).toBe(Math.ceil((at9 + 60 + 17) / 60));
  });

  it("counts a sitting once, though a lister that never pauses keeps one burst going across reads", () => {
    const r = hourlyFrom(paced(90, 4), 6);
    for (const x of r)
      expect(x.facts?.watched_sittings ?? 0, `hour ${x.hour}`).toBeLessThanOrEqual(Math.ceil((x.hour * 60) / 45));
    // Of two counts of one row, the one that watched more sittings is kept.
    const a = { bursts: 3, first: "2026-09-01T00:20:00Z", last: "2026-09-01T02:20:00Z", sittings: 3 };
    expect(laterPrior(a, { ...a, last: "2026-09-01T01:20:00Z", sittings: 6 })?.sittings).toBe(6);
  });

  it("a scheduled tool that stops is told nothing while its sittings age out of the read", () => {
    const r = hourlyFrom(paced(10, 60), 40);
    expect(toldAt(r).every((h) => h <= 6)).toBe(true);
    for (const x of r.filter((y) => y.hour >= 6 && y.states.length > 0)) expect(x.states).toEqual(["PERSISTING"]);
  });

  // One run at hour `h` after watch start `W`, reading the 25-hour window before its 15-minute lag.
  function runAtHour(
    W: IsoDateTime,
    runs: readonly { t: number; events: EventRecord[] }[],
    h: number,
    board: readonly Finding[],
    announced: Announced,
  ) {
    const now = at(W, h * 60 * MIN);
    const to = Date.parse(now) - 15 * MIN;
    const events = runs.filter((r) => r.t >= to - 25 * 60 * MIN && r.t + 2 * MIN <= to).flatMap((r) => r.events);
    const input = dayZeroEstate(events);
    const found = V043_CASE.pick(
      engine(V043, {
        ...input,
        clock: { ...input.clock, now },
        run: { ...input.run, watching_since: W },
        history: { baseline: [...board], resolved: [], elsewhere: elsewhereOf(announced) },
      }),
    );
    return check(now, found, { baseline: board, watching_since: W, announced });
  }

  function burstRuns(W: IsoDateTime, starts: readonly number[]) {
    const T0 = Date.parse((burstEvents()[0] as EventRecord).time);
    return starts.map((m) => {
      const t = Date.parse(W) + m * MIN;
      return { t, events: burstEvents(BURST_NAMES, 5).map((e) => ({ ...e, time: at(e.time, t - T0) })) };
    });
  }

  it("carries watched_sittings across the hourly chain into the daily full scan on a six-hourly tool", () => {
    const W = "2026-09-01T00:00:00.000Z" as IsoDateTime;
    const runs = burstRuns(W, paced(6, 360));
    let hourlyBoard: Finding[] = [];
    const hourlyBoards: { hour: number; findings: Finding[] }[] = [];
    for (let h = 1; h <= 31; h++) {
      const res = runAtHour(W, runs, h, hourlyBoard, new Map());
      hourlyBoard = res.findings;
      hourlyBoards.push({ hour: h, findings: res.findings });
    }
    const recentBoards = (upTo: number) =>
      announcedOn(hourlyBoards.filter((b) => b.hour >= upTo - 25 && b.hour <= upTo).map((b) => b.findings));

    // Daily full scan at hour 7 (two sittings), then hour 31 after hourly check 31 recorded sitting 6 on pace.
    const full7 = runAtHour(W, runs, 7, [], recentBoards(7));
    const full31After = runAtHour(W, runs, 31, full7.findings, recentBoards(31));
    expect(full31After.findings[0]).toMatchObject({
      state: "PERSISTING",
      facts: { watched_sittings: 6, on_pace: true },
    });
    expect(full31After.counts).toMatchObject({ NEW: 0, CHANGED: 0 });

    // Full scan at hour 31 before hourly check 31 ran (elsewhere holds 5 sittings from h30, prior full scan held 2).
    const full31Before = runAtHour(W, runs, 31, full7.findings, recentBoards(30));
    expect(full31Before.findings[0]).toMatchObject({
      state: "PERSISTING",
      facts: { watched_sittings: 6, on_pace: true },
    });
    expect(full31Before.counts).toMatchObject({ NEW: 0, CHANGED: 0 });
  });

  it("keeps aged on_pace across chains when a six-hourly tool stops after sitting 6 and the full scan runs at hour 53", () => {
    const W = "2026-09-01T00:00:00.000Z" as IsoDateTime;
    const steady = paced(6, 360);
    const runs = burstRuns(W, steady);
    let hourlyBoard: Finding[] = [];
    const hourlyBoards: { hour: number; findings: Finding[] }[] = [];
    for (let h = 1; h <= 53; h++) {
      const res = runAtHour(W, runs, h, hourlyBoard, new Map());
      hourlyBoard = res.findings;
      hourlyBoards.push({ hour: h, findings: res.findings });
    }
    expect(hourlyBoards.find((b) => b.hour === 31)?.findings[0]?.facts.on_pace).toBe(true);
    const recentBoards = (upTo: number) =>
      announcedOn(hourlyBoards.filter((b) => b.hour >= upTo - 25 && b.hour <= upTo).map((b) => b.findings));

    // Prior daily full scan ran at hour 29 (before sitting 6, so its own board never recorded on_pace).
    const full29 = runAtHour(W, runs, 29, [], recentBoards(29));
    expect(full29.findings[0]?.facts.on_pace).toBeUndefined();

    // Daily full scan at hour 53 reads only sitting 6 (30h20): hourly boards recorded on_pace for it, so no CHANGED.
    const full53 = runAtHour(W, runs, 53, full29.findings, recentBoards(53));
    expect(full53.findings[0]).toMatchObject({ state: "PERSISTING", facts: { on_pace: true } });
    expect(full53.counts).toMatchObject({ NEW: 0, CHANGED: 0 });

    // A later burst off the pace after sitting 6 is still reported as CHANGED.
    const lateRuns = burstRuns(W, [...steady, 48 * 60 + 20]);
    const full53Late = runAtHour(W, lateRuns, 53, full29.findings, recentBoards(52));
    expect(full53Late.findings[0]?.state).toBe("CHANGED");
    expect(full53Late.counts.CHANGED).toBe(1);
  });
});

describe("the lifecycle's silence on the pace", () => {
  const two = () => {
    const first = V043_CASE.burst(0);
    const second = V043_CASE.burst(90 * MIN);
    const h1 = check(at((first[0] as EventRecord).time, 30 * MIN), findIn(V043_CASE, first));
    const [again] = findIn(V043_CASE, [...first, ...second], undefined, h1.findings);
    return { h1, again: again as Finding, T: at((second[0] as EventRecord).time, 30 * MIN) };
  };

  it("holds for the rule that marks a pace only: another rule's row with the fact is told", () => {
    const { h1, again, T } = two();
    const paced = { ...again, facts: { ...again.facts, on_pace: true } };
    expect(check(T, [paced], { baseline: h1.findings }).findings[0]?.state).toBe("PERSISTING");
    const other = (f: Finding): Finding => ({ ...f, rule_id: "V-018" as Finding["rule_id"] });
    const told = check(T, [other(paced)], { baseline: h1.findings.map(other) });
    expect(told.findings[0]?.state).toBe("CHANGED");
  });

  it("reads the pace only from a row that was observed, not from a coverage note", () => {
    const { h1, again, T } = two();
    const filed = h1.findings[0] as Finding;
    const note = {
      ...filed,
      facts: {
        ...filed.facts,
        declared_unobserved: true,
        on_pace: true,
        last_burst_at: again.facts.last_burst_at as string,
      },
    };
    const announced = new Map([
      [
        filed.fingerprint,
        { first_seen: filed.first_seen, announced_burst_at: filed.facts.announced_burst_at as string },
      ],
    ]);
    const out = check(T, [again], { baseline: [note], announced });
    expect(out.findings[0]?.state).toBe("CHANGED");
  });
});

import { describe, expect, it } from "vitest";
import type { Finding } from "../model/index.js";
import { V003_CHAIN_TITLE, V003_RULE_ID } from "../rules/clauses/V-003.js";
import { V004_CROSS_USER_TITLE, V004_RULE_ID } from "../rules/clauses/V-004.js";
import { Rand } from "../testing/rng.js";
import { readProposal } from "../verifier/parse.js";
import { ruleKey } from "../verifier/standing/derive.js";
import {
  type CitedEvent,
  type DraftInput,
  draftProposals,
  type LiveOrder,
  type LookupAttempt,
  lookupOutcome,
  PROPOSAL_ABSENT_MS,
  proposalDeadline,
  proposalKey,
  settledEvents,
  settledKey,
} from "./propose.js";

// ("Throttling is its own outcome"; red team H10, failure). The scanner proposes a live order's finding after
// detection; a PERSISTING finding is proposed again while its last proposal is unresolved; a throttled lookup is
// `trail_throttled` and pending, never DEFEND_PROPOSAL_FALSE.

const ACCOUNT = "111122223333";
const REGION = "us-east-1";
const HASH_A = "a".repeat(64);
const HASH_B = "b".repeat(64);
const NOW = Date.parse("2026-10-22T10:00:00Z");
const MIN = 60_000;

const uuid = (n: number) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;
const tid = (n: number) => `t/${uuid(n)}`;

const V004 = ruleKey(V004_RULE_ID, V004_CROSS_USER_TITLE);
const V003 = ruleKey(V003_RULE_ID, V003_CHAIN_TITLE);

function finding(id: string, rule: readonly [string, string], state: string, refs: readonly string[]): Finding {
  return {
    finding_id: `f/${id.padEnd(10, "x")}`,
    rule_id: rule[0],
    title: rule[1],
    state,
    account: ACCOUNT,
    evidence: refs.map((ref) => ({ ref, fields: [], ahash_at_eval: "0".repeat(64) })),
  } as unknown as Finding;
}

function events(times: Record<number, number>): (t: string) => CitedEvent | null {
  return (t) => {
    const n = Number.parseInt(t.slice(-12), 16);
    const at = times[n];
    return at === undefined ? null : { account: ACCOUNT, region: REGION, event_id: uuid(n), event_time: at };
  };
}

function input(over: Partial<DraftInput>): DraftInput {
  let n = 0;
  return {
    instance_id: "prod",
    run_id: "01JZ0000000000000000000000",
    now: NOW,
    orders: [{ hash: HASH_A, rule: V004, max_event_age_s: 3600 }],
    findings: [],
    event: events({}),
    lastProposal: () => null,
    settled: new Set(),
    random: () => new Uint8Array(10).fill(++n),
    ...over,
  };
}

describe("the slow path: what the scanner proposes (DF-S48)", () => {
  it("proposes each NEW, REOPENED or CHANGED finding of a live order's rule, and nothing else", () => {
    const rule = [V004_RULE_ID, V004_CROSS_USER_TITLE] as const;
    const findings = [
      finding("New", rule, "NEW", [tid(1)]),
      finding("Reopened", rule, "REOPENED", [tid(2)]),
      finding("Changed", rule, "CHANGED", [tid(3)]),
      finding("Resolved", rule, "RESOLVED", [tid(4)]),
      finding("Shadow", rule, "SHADOW", [tid(5)]),
      finding("Persisting", rule, "PERSISTING", [tid(6)]),
      finding("Other", ["V-001", "Something else"], "NEW", [tid(7)]),
    ];
    const times = Object.fromEntries([1, 2, 3, 4, 5, 6, 7].map((n) => [n, NOW - 10 * MIN]));
    const out = draftProposals(input({ findings, event: events(times) }));
    expect(out.proposals.map((p) => p.body.finding_id)).toEqual(["f/Newxxxxxxx", "f/Reopenedxx", "f/Changedxxx"]);
    for (const p of out.proposals) {
      expect(p.body.order).toBe(HASH_A);
      expect(p.body.events).toHaveLength(1);
      // The verifier's own reader takes every proposal the scanner writes.
      expect(() => readProposal(JSON.parse(JSON.stringify(p.body)))).not.toThrow();
      expect(p.key).toMatch(/^proposals\/defend\/2026102210\/[0-9A-HJKMNP-TV-Z]{26}\.json$/);
    }
  });

  it("proposes a PERSISTING finding again while its last proposal is unresolved, and stops once the ledger settles it", () => {
    const f = finding("Persist", [V004_RULE_ID, V004_CROSS_USER_TITLE], "PERSISTING", [tid(9)]);
    const last = [{ account: ACCOUNT, region: REGION, event_id: uuid(9) }];
    const base = input({ findings: [f], event: events({ 9: NOW - 20 * MIN }), lastProposal: () => last });
    expect(draftProposals(base).proposals.map((p) => p.body.events[0]?.event_id)).toEqual([uuid(9)]);

    // A throttled lookup leaves the proposal unresolved: `trail_throttled` settles nothing.
    const throttled = settledEvents([{ kind: "trail_throttled", order: HASH_A }]);
    expect(draftProposals({ ...base, settled: throttled }).proposals).toHaveLength(1);

    for (const kind of ["standing_fired", "held_firing", "rehearsal_match"]) {
      const settled = settledEvents([{ kind, order: HASH_A, event: { event_id: uuid(9) } }]);
      expect(settled.has(settledKey(HASH_A, uuid(9))), kind).toBe(true);
      expect(draftProposals({ ...base, settled }).proposals, kind).toHaveLength(0);
    }
    // Settled under another order: still unresolved under this one.
    const other = settledEvents([{ kind: "standing_fired", order: HASH_B, event: { event_id: uuid(9) } }]);
    expect(draftProposals({ ...base, settled: other }).proposals).toHaveLength(1);
    // Never proposed before: a PERSISTING finding is not proposed for the first time.
    expect(draftProposals({ ...base, lastProposal: () => null }).proposals).toHaveLength(0);
  });

  it("never proposes past the order's event-age bound, nor an event it cannot cite", () => {
    const rule = [V004_RULE_ID, V004_CROSS_USER_TITLE] as const;
    const findings = [
      finding("Fresh", rule, "NEW", [tid(1)]),
      finding("Stale", rule, "NEW", [tid(2)]),
      finding("Unknown", rule, "NEW", [tid(3)]),
      finding("Noevent", rule, "NEW", ["e_0123456789abcdef"]),
    ];
    const out = draftProposals(input({ findings, event: events({ 1: NOW - 59 * MIN, 2: NOW - 61 * MIN }) }));
    expect(out.proposals.map((p) => p.body.finding_id)).toEqual(["f/Freshxxxxx"]);
    expect(out.skipped).toEqual({ stale: 1, uncited: 2 });
  });

  it("cites V-003's creation and its newest step, and one proposal per live order on the rule", () => {
    const f = finding("Chain", [V003_RULE_ID, V003_CHAIN_TITLE], "NEW", [tid(1), tid(2), tid(3)]);
    const orders: LiveOrder[] = [
      { hash: HASH_A, rule: V003, max_event_age_s: 3600 },
      { hash: HASH_B, rule: V003, max_event_age_s: 3600 },
    ];
    const out = draftProposals(
      input({ orders, findings: [f], event: events({ 1: NOW - 30 * MIN, 2: NOW - 20 * MIN, 3: NOW - 25 * MIN }) }),
    );
    expect(out.proposals.map((p) => p.body.order)).toEqual([HASH_A, HASH_B]);
    expect(out.proposals[0]?.body.events.map((e) => e.event_id)).toEqual([uuid(1), uuid(2)]);
    expect(new Set(out.proposals.map((p) => p.key)).size).toBe(2);
    // A chain with no step cannot be re-proved from two events: not proposed.
    const lone = finding("Lone", [V003_RULE_ID, V003_CHAIN_TITLE], "NEW", [tid(1)]);
    expect(draftProposals(input({ orders, findings: [lone], event: events({ 1: NOW - MIN }) })).proposals).toEqual([]);
  });
});

// ---- the verifier's lookup outcome --------------------------------------------------------------------------------

const DEADLINE = NOW + 6 * 3_600_000;

/** The reference model, written from the design's sentences and nothing else. */
function reference(attempts: readonly LookupAttempt[], now: number, deadline: number): string {
  if (attempts.some((a) => a.result === "found")) return "found";
  const absent = attempts.filter((a) => a.result === "absent").map((a) => a.at);
  if (absent.length > 0 && Math.max(...absent) - Math.min(...absent) >= PROPOSAL_ABSENT_MS) return "false";
  if (now >= deadline) return "expired";
  return "pending";
}

function history(r: Rand, mix: readonly LookupAttempt["result"][]): LookupAttempt[] {
  const out: LookupAttempt[] = [];
  let at = NOW;
  for (let i = r.int(0, 40); i > 0; i--) {
    at += r.int(0, 20 * MIN);
    out.push({ at, result: mix[r.int(0, mix.length - 1)] as LookupAttempt["result"] });
  }
  return out;
}

describe("throttling is its own outcome (DF-S48)", () => {
  it("is never false however long the lookups throttle; trail_throttled is recorded once, then backs off", () => {
    const attempts: LookupAttempt[] = [];
    let at = NOW;
    const gaps: number[] = [];
    for (let i = 0; i < 20; i++) {
      attempts.push({ at, result: "throttled" });
      const o = lookupOutcome(attempts, { now: at, deadline: DEADLINE });
      expect(o.kind).toBe("pending");
      if (o.kind !== "pending") return;
      expect(o.throttled).toBe(true);
      expect(o.record).toBe(i === 0 ? "trail_throttled" : null);
      gaps.push(o.next_at - at);
      at = o.next_at;
    }
    // Backoff: never shorter than the last wait, capped, and never past the event's age bound.
    for (let i = 1; i < gaps.length; i++) expect(gaps[i]).toBeGreaterThanOrEqual(gaps[i - 1] as number);
    expect(Math.max(...gaps)).toBeLessThanOrEqual(15 * MIN);
    expect(lookupOutcome(attempts, { now: DEADLINE, deadline: DEADLINE })).toEqual({
      kind: "expired",
      throttled: true,
    });
  });

  it("is false only after 30 minutes of successful lookups that found nothing", () => {
    const a = (m: number, result: LookupAttempt["result"]): LookupAttempt => ({ at: NOW + m * MIN, result });
    const at = (m: number) => ({ now: NOW + m * MIN, deadline: DEADLINE });
    expect(lookupOutcome([a(0, "absent"), a(29, "absent")], at(29)).kind).toBe("pending");
    expect(lookupOutcome([a(0, "absent"), a(30, "absent")], at(30))).toEqual({ kind: "false", why: "absent" });
    // Thirty minutes of throttling around one successful lookup proves nothing.
    expect(lookupOutcome([a(0, "throttled"), a(15, "absent"), a(30, "throttled")], at(30)).kind).toBe("pending");
    // An access refusal is not a successful lookup either.
    expect(lookupOutcome([a(0, "refused"), a(40, "absent")], at(40)).kind).toBe("pending");
    // Found at any point: the verifier judges the record.
    expect(lookupOutcome([a(0, "absent"), a(10, "found")], at(10))).toEqual({ kind: "found" });
    // Past the age bound with no proof: it ends, not false.
    expect(lookupOutcome([a(0, "absent")], { now: DEADLINE, deadline: DEADLINE })).toEqual({
      kind: "expired",
      throttled: false,
    });
    expect(lookupOutcome([], at(0))).toMatchObject({ kind: "pending", next_at: NOW, record: null });
  });

  it("agrees with the reference model, and a history without a successful absence is never false (property)", () => {
    const r = new Rand(4801);
    const all: LookupAttempt["result"][] = ["throttled", "absent", "found", "refused"];
    for (let i = 0; i < 3000; i++) {
      const h = history(r, i % 3 === 0 ? ["throttled", "refused"] : all);
      const now = (h.at(-1)?.at ?? NOW) + r.int(0, 10 * MIN);
      const deadline = NOW + r.int(0, 12 * 3_600_000);
      const got = lookupOutcome(h, { now, deadline });
      expect(got.kind, JSON.stringify(h)).toBe(reference(h, now, deadline));
      if (!h.some((x) => x.result === "absent")) expect(got.kind).not.toBe("false");
      if (got.kind === "pending") {
        expect(got.next_at).toBeGreaterThanOrEqual(Math.min(now, deadline));
        expect(got.next_at).toBeLessThanOrEqual(deadline);
        expect(got.throttled).toBe(h.at(-1)?.result === "throttled");
        expect(got.record === "trail_throttled").toBe(
          h.at(-1)?.result === "throttled" && h.filter((x) => x.result === "throttled").length === 1,
        );
      }
    }
  });

  it("dates a proposal's deadline and names its key", () => {
    expect(proposalDeadline("2026-10-22T10:00:00Z", 3600)).toBe(NOW + 3_600_000);
    expect(proposalKey(NOW, "01JZ0000000000000000000000")).toBe(
      "proposals/defend/2026102210/01JZ0000000000000000000000.json",
    );
  });
});

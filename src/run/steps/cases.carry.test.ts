import { describe, expect, it } from "vitest";
import type { Case as ShownCase } from "../../console/model/cases.js";
import { buildCaseSeeds } from "../../intel/cases.js";
import type { CoverageSource } from "../../intel/coverage-phase.js";
import { caseStatus, QUIET_CLOSE_MS, type StatusInput } from "../../intel/status.js";
import { buildEvidenceStore, ReadonlyMapView } from "../../intel/store.js";
import { ACCOUNT, event, finding, RUN_ID } from "../../model/__fixtures__/samples.js";
import type { CaseIndexEntry } from "../../model/case-index.js";
import type { EventRecord } from "../../model/event.js";
import { eidFor } from "../../model/evidence.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../model/finding.js";
import type { Tid } from "../../model/primitives.js";
import { dueCaseNotices } from "../../notify/case-notice.js";
import {
  carriedCases,
  coverageSourcesOf,
  decideCases,
  lowersAttack,
  type PriorVerdict,
  redecidedSeeds,
} from "./cases.js";
import { runPhaseA } from "./investigate.js";

// A true attack is never lost or lowered by the clock alone: an open case whose findings have left the board is
// carried at its last verdict, decided again by the status rules; a case is lowered out of the attack state only for a
// reason the board reads (its signal resolved away, or history), a signed close or downgrade, or a hold.

const WATCH = "2026-09-08T06:00:00.000Z";
const T = (min: number): string => new Date(Date.parse(WATCH) + min * 60_000).toISOString();
const DAY_MIN = 24 * 60;
const tid = (n: number): Tid => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (n: number): string => n.toString(16).padStart(32, "0");
const sha = (c: string): string => c.repeat(64);

function call(n: number, min: number, over: Partial<EventRecord> = {}): EventRecord {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      time: T(min),
      event_name: "CreateRole",
      read_only: false,
      request: {},
      response_ref: undefined,
      resources: [],
      ...over,
      principal: { ...base.principal, arn_h: h(1000), handle: "user-1", access_key_h: h(1) },
    }),
  ) as EventRecord;
}

function fnd(
  n: number,
  rule: string,
  refs: readonly string[],
  facts: Finding["facts"] = {},
  over: Partial<Finding> = {},
) {
  const fingerprint = fingerprintFor(rule as Finding["rule_id"], 1, [`carry-${n}`]);
  return {
    ...finding(),
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: rule,
    mode: "log",
    state: "PERSISTING",
    severity: { floor: "medium", ceiling: "medium", assigned: "medium", reasons: [] },
    first_seen: T(60),
    last_seen: T(60),
    evidence: refs.map((ref) => ({ ref, fields: ["event_name"], ahash_at_eval: "a".repeat(64) })),
    facts,
    ...over,
  } as Finding;
}

function storeOf(events: EventRecord[], findings: Finding[], now: string = T(120)) {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "log",
    aws_now: now,
    horizon: now,
    evidence: [],
    events,
    findings,
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
    watching_since: WATCH,
    deployment: [],
  });
}

function entry(over: Partial<CaseIndexEntry> = {}): CaseIndexEntry {
  return {
    case_id: sha("c"),
    merged_from: [],
    opened_at: T(60),
    updated_at: T(70),
    seed_fingerprints: [sha("d")],
    status: "active_attack",
    phase: "quiet",
    severity: "high",
    case_sha256: sha("e"),
    ...over,
  };
}
const verdict = (e: CaseIndexEntry): PriorVerdict => ({
  entry: e,
  prior: {
    case_id: e.case_id,
    merged_from: [...e.merged_from],
    opened_at: e.opened_at,
    seed_fingerprints: [...e.seed_fingerprints],
  },
});
const view = (e: CaseIndexEntry) => ({ case_id: e.case_id, status: e.status }) as unknown as ShownCase;
const source = (dark: CoverageSource["dark"] = []) =>
  ({ id: "trail:org", read_from: T(-DAY_MIN), read_through: T(10 * DAY_MIN), dark }) as unknown as CoverageSource;

function carry(
  e: CaseIndexEntry,
  o: { now?: string; findings?: Finding[]; events?: EventRecord[]; decisions?: unknown[]; dark?: boolean } = {},
) {
  const [out] = carriedCases({
    store: storeOf(o.events ?? [], o.findings ?? [], o.now ?? T(26 * 60)),
    verdicts: [verdict(e)],
    decided: [],
    decisions: (o.decisions ?? []) as Parameters<typeof carriedCases>[0]["decisions"],
    sources: [o.dark === true ? source([{ from: T(30 * 60), to: null }]) : source()],
    tick_ms: 15 * 60_000,
    shown: new Map([[e.case_id, view(e)]]),
  });
  return out;
}

describe("the status rules carry an attack an earlier run decided", () => {
  const base: StatusInput = {
    now: T(26 * 60),
    tick_ms: 15 * 60_000,
    seeds: [T(70)],
    signals: [],
    facts: [],
    actors: [],
    holds: [],
    workloads: [],
    decisions: [],
    coverage: [{ from: T(70), to: T(10 * DAY_MIN) }],
    carried_attack: T(70),
  };

  it("stands with time, a week and more, and never closes quietly", () => {
    for (const now of [T(26 * 60), T(8 * DAY_MIN)]) {
      const s = caseStatus({ ...base, now });
      expect(s.status).toBe("active_attack");
      expect(s.basis).toBe("carried");
    }
  });

  it("ends at a signed close or downgrade through its last record, never at one before it", () => {
    const close = { kind: "close" as const, through: T(70), effective_at: T(100) };
    expect(caseStatus({ ...base, decisions: [close] }).status).toBe("closed");
    expect(caseStatus({ ...base, decisions: [{ ...close, through: T(69) }] }).status).toBe("active_attack");
    const down = { kind: "downgrade" as const, through: T(70), effective_at: T(100) };
    expect(caseStatus({ ...base, decisions: [down] })).toMatchObject({
      status: "suspected",
      basis: "signed_downgrade",
    });
  });

  it("is contained by a hold confirmed after it, and not by one placed before it", () => {
    const actor = {
      actor_id: "principal:x" as never,
      kind: "principal" as const,
      entry: "lineage" as const,
      first_seen: T(0),
    };
    const hold = (placed: number) => ({
      actor_id: actor.actor_id,
      placed_at: T(placed),
      confirmed_at: T(26 * 60),
      expires_at: T(30 * 60),
    });
    expect(caseStatus({ ...base, actors: [actor], holds: [hold(80)] }).status).toBe("contained");
    expect(caseStatus({ ...base, actors: [actor], holds: [hold(60)] }).status).toBe("active_attack");
  });

  it("without it, the same record alone is suspected", () => {
    const { carried_attack: _c, ...none } = base;
    expect(caseStatus({ ...none, now: T(26 * 60) }).status).toBe("suspected");
  });
});

describe("what lowers an attack an earlier run decided", () => {
  const stop = call(1, 30, { event_name: "StopLogging", event_source: "cloudtrail.amazonaws.com" });
  const old = call(2, -30, { event_name: "StopLogging", event_source: "cloudtrail.amazonaws.com" });
  const tamper = (n: number, refs: string[], facts: Finding["facts"]) =>
    fnd(n, "V-002", refs, { check: "ev_trail_stop", keyed_by: "event", target: "trail", ...facts });
  const fps = (...f: Finding[]) => new Set(f.map((x) => x.fingerprint));

  it("a judged tamper on a resolved trail standing on the board is no reason", () => {
    const f = tamper(1, [stop.tid], {});
    expect(lowersAttack(fps(f), storeOf([stop], [f]))).toBe(false);
  });

  it("nothing of the case on the board (its calls left the read window, or a short read) is no reason", () => {
    const f = tamper(1, [stop.tid], {});
    expect(lowersAttack(fps(f), storeOf([], []))).toBe(false);
  });

  it("an unresolved target, a posture row, a resolved row or history is a reason", () => {
    const unresolved = tamper(1, [stop.tid], { check: "ev_bucket_unresolved", target: "unresolved" });
    expect(lowersAttack(fps(unresolved), storeOf([stop], [unresolved]))).toBe(true);
    const record = finding().evidence.map((c) => c.ref);
    const posture = fnd(2, "V-002", record, { check: "detector_absent", keyed_by: "record" }, { state: "BASELINE" });
    expect(lowersAttack(fps(posture), storeOf([], [posture]))).toBe(true);
    const resolved = tamper(3, [stop.tid], {});
    const gone = { ...resolved, state: "RESOLVED", resolved_at: T(100), age_days: 0 } as Finding;
    expect(lowersAttack(fps(gone), storeOf([stop], [gone]))).toBe(true);
    const history = fnd(4, "V-003", [old.tid], { before_install: true });
    expect(lowersAttack(fps(history), storeOf([old], [history]))).toBe(true);
  });

  it("a finding of another rule that is judged is no reason, and neither is a finding of another case", () => {
    const role = fnd(5, "V-003", [stop.tid]);
    expect(lowersAttack(fps(role), storeOf([stop], [role]))).toBe(false);
    const unresolved = tamper(6, [stop.tid], { check: "ev_bucket_unresolved", target: "unresolved" });
    expect(lowersAttack(fps(role), storeOf([stop], [role, unresolved]))).toBe(false);
  });
});

describe("an open case whose findings have left the board is carried", () => {
  it("an attack stays an attack, same id, its view kept with that status", () => {
    const e = entry();
    const out = carry(e);
    expect(out?.entry).toEqual(e);
    expect(out?.status).toMatchObject({ status: "active_attack", basis: "carried" });
    expect(out?.view).toMatchObject({ case_id: e.case_id, status: "active_attack" });
    expect(carry(e, { now: T(9 * DAY_MIN) })?.entry.status).toBe("active_attack");
  });

  it("an attack whose finding the board now reads as no signal leaves the attack state, and is still a case", () => {
    const stop = call(1, 30, { event_name: "StopLogging", event_source: "cloudtrail.amazonaws.com" });
    const f = fnd(1, "V-002", [stop.tid], { check: "ev_bucket_unresolved", keyed_by: "event", target: "unresolved" });
    const out = carry(entry({ seed_fingerprints: [f.fingerprint] }), { findings: [f], events: [stop] });
    expect(out?.entry.status).toBe("suspected");
    expect(out?.view?.status).toBe("suspected");
  });

  it("a suspected case keeps its status, and closes quietly a week after its last record, not before", () => {
    const e = entry({ status: "suspected" });
    expect(carry(e)?.entry.status).toBe("suspected");
    expect(carry(e, { now: T(70 + QUIET_CLOSE_MS / 60_000 - 1) })?.entry.status).toBe("suspected");
    expect(carry(e, { now: T(70 + QUIET_CLOSE_MS / 60_000) })?.status).toMatchObject({
      status: "closed",
      basis: "quiet_close",
    });
  });

  it("a suspected case does not close quietly over a read with a gap, nor one last shown blind", () => {
    const now = T(70 + QUIET_CLOSE_MS / 60_000);
    expect(carry(entry({ status: "suspected" }), { now, dark: true })?.entry.status).toBe("suspected");
    expect(carry(entry({ status: "suspected", phase: "blind" }), { now })?.entry.status).toBe("suspected");
  });

  it("a signed close through its last record closes it; a held attack stays held", () => {
    const close = { kind: "close", case_id: sha("c"), through: T(70), effective_at_ms: Date.parse(T(90)) };
    expect(carry(entry(), { decisions: [close] })?.entry.status).toBe("closed");
    expect(carry(entry({ status: "contained" }))?.entry.status).toBe("contained");
  });

  it("carries no closed case and none this run decided again", () => {
    const store = storeOf([], []);
    const input = {
      store,
      decisions: [],
      sources: [source()],
      tick_ms: 15 * 60_000,
      shown: new Map<string, ShownCase>(),
    };
    expect(carriedCases({ ...input, verdicts: [verdict(entry({ status: "closed" }))], decided: [] })).toEqual([]);
    const decided = [{ case: { case_id: sha("f"), merged_from: [sha("c")] } }] as never;
    expect(carriedCases({ ...input, verdicts: [verdict(entry())], decided })).toEqual([]);
    // With no snapshot holding it, it stays in the index unseen.
    expect(carriedCases({ ...input, verdicts: [verdict(entry())], decided: [] })[0]?.view).toBeNull();
  });
});

describe("a case re-decided from its findings keeps an earlier attack verdict without a reason to lower it", () => {
  // One judged key made after the watch start: a suspected case on its own.
  const made = call(1, 60, { event_name: "CreateAccessKey" });
  const role = fnd(1, "V-004", [made.tid], {}, { state: "NEW" });
  const decide = (findings: Finding[], verdicts: PriorVerdict[] = []) => {
    const store = storeOf([made], findings);
    const seeds = buildCaseSeeds(store, []);
    const inv = runPhaseA({ store, seeds, now: () => 0 });
    return decideCases({
      store,
      seeds: seeds.cases,
      investigations: inv.cases,
      prior: verdicts.map((v) => v.prior),
      verdicts,
      decisions: [],
      sources: coverageSourcesOf(store, T(-60)),
      tick_ms: 15 * 60_000,
      exact: {},
      protected_arns: [],
    });
  };
  const fresh = decide([role]);
  const id = fresh.cases[0]?.case.case_id ?? "";
  const earlier = (fps: string[]) =>
    verdict(entry({ case_id: id, seed_fingerprints: fps, opened_at: T(60), updated_at: T(60) }));

  it("is suspected with no earlier verdict", () => {
    expect(fresh.cases.map((r) => r.case.status)).toEqual(["suspected"]);
  });

  it("an earlier attack verdict stands, told no second time while a run delivered it", () => {
    const out = decide([role], [earlier([role.fingerprint])]);
    expect(out.cases.map((r) => [r.case.case_id, r.case.status, r.status.basis])).toEqual([
      [id, "active_attack", "carried"],
    ]);
    const n = out.notices.filter((x) => x.kind === "under_attack");
    expect(n).toEqual([expect.objectContaining({ case_id: id, continues: true })]);
    const key = `${id}|under_attack|2026-01-01T00:00:00.000Z`;
    expect(dueCaseNotices(n, new Set([key])).due).toEqual([]);
    expect(dueCaseNotices(n, new Set()).due).toHaveLength(1);
  });

  it("the case's finding of a signal rule now read as no signal lowers it", () => {
    const stop = call(2, 61, { event_name: "StopLogging", event_source: "cloudtrail.amazonaws.com" });
    const unresolved = fnd(2, "V-002", [stop.tid], {
      check: "ev_bucket_unresolved",
      keyed_by: "event",
      target: "unresolved",
    });
    const store = storeOf([made, stop], [role, unresolved]);
    expect(lowersAttack(new Set([role.fingerprint, unresolved.fingerprint]), store)).toBe(true);
    const out = decide([role, unresolved], [earlier([role.fingerprint, unresolved.fingerprint])]);
    expect(out.cases.find((r) => r.case.case_id === id)?.case.status).toBe("suspected");
  });
});

describe("a notice that continues an earlier run's state is told once", () => {
  const n = {
    case_id: sha("a"),
    kind: "under_attack" as const,
    severity: "high" as const,
    dark: [],
    at: T(0),
    since: T(10),
  };
  it("an attack is paged once per episode: while the case stays open a later start pages nothing", () => {
    // (a) Paged at T(5); a full check lowered it to suspected, and a later check raises it again dated T(10).
    expect(dueCaseNotices([n], new Set([`${sha("a")}|under_attack|${T(5)}`])).due).toEqual([]);
    expect(dueCaseNotices([n], new Set([`${sha("a")}|under_attack|${T(10)}`])).due).toEqual([]);
    // (d) Another case's attack still pages, and so does a case's first page.
    expect(dueCaseNotices([n], new Set([`${sha("b")}|under_attack|${T(5)}`])).due).toHaveLength(1);
    expect(dueCaseNotices([n], new Set()).due).toHaveLength(1);
    // A close of another case, or of another page of this one, does not end this episode.
    expect(
      dueCaseNotices(
        [n],
        new Set([`${sha("a")}|under_attack|${T(5)}`, `${sha("b")}|closed|${T(5)}`, `${sha("a")}|closed|${T(4)}`]),
      ).due,
    ).toEqual([]);
    // A blinded state of the same case is its own notice, dated from its own start.
    const blind = { ...n, kind: "blinded" as const, dark: ["trail:x"] };
    expect(dueCaseNotices([blind], new Set([`${sha("a")}|under_attack|${T(5)}`])).due).toHaveLength(1);
    expect(dueCaseNotices([blind], new Set([`${sha("a")}|blinded|${T(5)}`])).due).toHaveLength(1);
  });
  it("once a run closed the paged case, a new attack on it pages again, once, with its new start", () => {
    // (b, c) Paged at T(5), then any close (signed, or quiet by a full check) marked beside that page.
    const sent = new Set([`${sha("a")}|under_attack|${T(5)}`, `${sha("a")}|closed|${T(5)}`]);
    const again = { ...n, since: T(20) };
    expect(dueCaseNotices([again], sent).due).toEqual([again]);
    // Delivered: the new episode is open, and a still later start pages nothing.
    const after = new Set([...sent, `${sha("a")}|under_attack|${T(20)}`]);
    expect(dueCaseNotices([{ ...n, since: T(30) }], after).due).toEqual([]);
  });
  it("a continuing state is due only while no run delivered that state of the case", () => {
    const c = { ...n, continues: true as const };
    expect(dueCaseNotices([c], new Set([`${sha("a")}|under_attack|${T(5)}`])).due).toEqual([]);
    expect(dueCaseNotices([c], new Set([`${sha("a")}|blinded|${T(5)}`])).due).toHaveLength(1);
    expect(dueCaseNotices([c], null).due).toHaveLength(1);
  });
});

describe("a persisting credential finding joins the case of the actor that used it", () => {
  const events = [call(1, 50), call(2, 55)];
  const first = fnd(1, "V-004", [tid(1)]);
  const second = fnd(2, "V-012", [tid(2)]);
  // Seen before the actor was, so it is the earliest finding of the case it joins.
  const cited = eidFor("ec2.instance", ACCOUNT, "us-east-1", "i-0123456789abcdef0");
  const pod = fnd(3, "V-001", [cited], { credential_h: h(1) }, { mode: "state", first_seen: T(10), last_seen: T(10) });
  const holding = (id: string, ...fs: Finding[]) =>
    verdict(entry({ case_id: id, seed_fingerprints: fs.map((f) => f.fingerprint) }));

  it("indexes 50,000 findings once for 500 prior cases", () => {
    const count = 500;
    const actors = Array.from({ length: count }, (_, i) => fnd(i, "V-004", [tid(i)]));
    const calls = actors.map((_, i) => {
      const e = call(i, 50);
      return { ...e, principal: { ...e.principal, access_key_h: h(i) } };
    });
    const prior = actors.map((f) => holding(f.fingerprint, f));
    // Each actor has one match. Count key reads so the bound is independent of machine speed.
    let reads = 0;
    const pods = Array.from({ length: 50_000 - count }, (_, i) => {
      const fingerprint = fingerprintFor("V-001", 1, [`pod-${i}`]);
      const key = h(i);
      return {
        ...pod,
        fingerprint,
        finding_id: findingIdFor(fingerprint),
        facts: {
          get credential_h() {
            reads++;
            return key;
          },
        },
      };
    });
    const findings = new ReadonlyMapView([...actors, ...pods].map((f) => [f.finding_id, f] as const));
    const store = { ...storeOf(calls, actors), findings };
    const seeds = redecidedSeeds(store, [], prior);
    expect(reads).toBeLessThanOrEqual(pods.length + count);
    expect(seeds.map((s) => s.seed_findings)).toEqual(actors.map((f, i) => [pods[i]?.finding_id, f.finding_id]));
  });

  it("keeps the case's id and holds both findings", () => {
    const store = storeOf(events.slice(0, 1), [first, pod]);
    const verdicts = [holding(sha("c"), first)];
    const seeds = redecidedSeeds(store, [], verdicts);
    expect(seeds.map((s) => [...s.seed_findings].sort())).toEqual([[first.finding_id, pod.finding_id].sort()]);
    const out = decideCases({
      store,
      seeds,
      investigations: runPhaseA({ store, seeds: { cases: seeds, skipped: [] }, now: () => 0 }).cases,
      prior: verdicts.map((v) => v.prior),
      verdicts,
      decisions: [],
      sources: coverageSourcesOf(store, WATCH),
      tick_ms: 15 * 60_000,
      exact: {},
      protected_arns: [],
    });
    expect(out.cases.map((r) => r.case.case_id)).toEqual([sha("c")]);
    expect([...(out.cases[0]?.case.seed_fingerprints ?? [])].sort()).toEqual(
      [first.fingerprint, pod.fingerprint].sort(),
    );
  });

  it("joins one case at most, and takes nothing another case or a fresh seed holds", () => {
    const store = storeOf(events, [first, second, pod]);
    const both = redecidedSeeds(store, [], [holding(sha("a"), first), holding(sha("b"), second)]);
    expect(both.map((s) => [...s.seed_findings].sort())).toEqual([
      [first.finding_id, pod.finding_id].sort(),
      [second.finding_id],
    ]);
    const fresh = buildCaseSeeds(storeOf(events, [{ ...second, state: "NEW" } as Finding]), []).cases;
    expect(fresh).toHaveLength(1);
    const beside = redecidedSeeds(storeOf(events, [first, second]), fresh, [holding(sha("a"), first)]);
    expect(beside.map((s) => s.seed_findings)).toEqual([[first.finding_id]]);
  });

  it("reserves findings of a closed case even though it is not seeded again", () => {
    const closed = verdict(entry({ status: "closed", seed_fingerprints: [pod.fingerprint] }));
    const seeds = redecidedSeeds(storeOf(events, [first, pod]), [], [holding(sha("a"), first), closed]);
    expect(seeds.map((s) => s.seed_findings)).toEqual([[first.finding_id]]);
  });
});

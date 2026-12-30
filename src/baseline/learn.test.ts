import { describe, expect, it } from "vitest";
import type { BaselineAccept } from "../authority/kernel/kinds/baseline-accept.js";
import { finding as sampleFinding } from "../model/__fixtures__/samples.js";
import {
  BehavioralAggregates,
  type EventRecord,
  ExcludedIndex,
  ExcludedSet,
  type Finding,
  type KeyedHash,
  sha256Hex,
} from "../model/index.js";
import { baseInput, event, healthyReceipts, receipt } from "../rules/__fixtures__/estate.js";
import {
  ALICE_H,
  ALICE_KEY,
  NEW_IP,
  NEW_NET,
  OFFICE_IP,
  OFFICE_NET,
  poisonedNetworkEstate,
  scopedHistoryFor,
} from "../rules/__fixtures__/V-017a.js";
import { V017A } from "../rules/core/V-017a.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import { type LearnInput, learn } from "./learn.js";

// rules read the days before today and today's raw counts; the learn step, after the seal and late meta, teaches today
// minus everything this run (and every earlier run of the day) accused, and only a signed `baseline.accept` releases
// one value of one dimension of it.

const KEY_ID = "0123456789abcdef";
const RUN_A = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";
const RUN_B = "01J9Q3ZK2M7HX8ABCDEFGHJKMP";
const D = "2026-09-08";
const NOW_MS = Date.parse("2026-09-08T06:00:00Z");
const hashTid = (t: string): KeyedHash => sha256Hex(`tid:${t}`).slice(0, 32);
const OTHER_KEY: KeyedHash = sha256Hex("AKIAEXAMPLEOTHER0001").slice(0, 32);

const office = (o: { time?: string; key?: KeyedHash } = {}): EventRecord =>
  event({
    principal_h: ALICE_H,
    access_key_h: o.key ?? ALICE_KEY,
    ip_h: OFFICE_IP,
    net_h: OFFICE_NET,
    ip_class: "unknown",
    name: "ListBuckets",
    read_only: true,
    time: o.time ?? "2026-09-08T03:00:00.000Z",
  });
const fromNew = (o: { time?: string; key?: KeyedHash } = {}): EventRecord =>
  event({
    principal_h: ALICE_H,
    access_key_h: o.key ?? ALICE_KEY,
    ip_h: NEW_IP,
    net_h: NEW_NET,
    ip_class: "unknown",
    name: "CreateAccessKey",
    read_only: false,
    time: o.time ?? "2026-09-08T04:00:00.000Z",
  });

function citing(e: readonly EventRecord[], over: Partial<Finding> = {}): Finding {
  const base = sampleFinding();
  return {
    ...base,
    rule_id: "V-017a",
    evidence: e.map((x) => ({
      ref: x.tid,
      fields: ["src.net_h"],
      ahash_at_eval: base.evidence[0]?.ahash_at_eval ?? "",
    })),
    ...over,
  };
}

function input(o: Partial<LearnInput>): LearnInput {
  return {
    previous: null,
    date: D,
    events: [],
    receipts: [receipt("cloudtrail-events")],
    fingerprintKeyId: KEY_ID,
    run_id: RUN_A,
    now_ms: NOW_MS,
    findings: [],
    prior_index: null,
    accepts: [],
    hash_tid: hashTid,
    ...o,
  };
}

const today = (out: ReturnType<typeof learn>) => out.roll.aggregates.daily[D];

describe("learn", () => {
  it("keeps every event a HIGH finding cites, in any state, and every event of its credential", () => {
    const accused = fromNew();
    const sameKeyOffice = office();
    const otherKey = office({ key: OTHER_KEY, time: "2026-09-08T02:00:00.000Z" });
    const out = learn(
      input({ events: [accused, sameKeyOffice, otherKey], findings: [citing([accused], { state: "RESOLVED" })] }),
    );
    expect(out.events_excluded).toBe(2);
    expect(today(out)?.principal_net).toEqual({ [`${ALICE_H}|${OFFICE_NET}`]: 1 });
    expect(today(out)?.principal_event).toEqual({ [`${ALICE_H}|ListBuckets`]: 1 });
    expect(out.excluded.tids_h).toEqual([hashTid(accused.tid)]);
    expect(out.excluded.lineage_h).toEqual([ALICE_KEY]);
    expect(out.excluded.reasons).toEqual(["finding_high", "lineage"]);
    expect(ExcludedSet.safeParse(out.excluded).success).toBe(true);
    expect(ExcludedIndex.safeParse(out.index).success).toBe(true);
  });

  it("teaches what a MEDIUM finding cites, and keeps what an Ember or a revoked key's use touched", () => {
    const medium = fromNew();
    const ember: EventRecord = {
      ...office({ key: OTHER_KEY }),
      ember: [{ kind: "secret", h: "a".repeat(64), field: "resource_arn", via: "target" }],
    };
    const revoked = office({ key: sha256Hex("revoked").slice(0, 32), time: "2026-09-08T01:00:00.000Z" });
    const out = learn(
      input({
        events: [medium, ember, revoked],
        findings: [
          citing([medium], { severity: { floor: "low", ceiling: "high", assigned: "medium", reasons: [] } }),
          citing([revoked], {
            rule_id: "V-004",
            severity: { floor: "low", ceiling: "high", assigned: "low", reasons: [] },
            facts: { code: "post_revocation" },
          }),
        ],
      }),
    );
    expect(today(out)?.principal_net).toEqual({ [`${ALICE_H}|${NEW_NET}`]: 1 });
    expect(out.excluded.reasons).toEqual(["ember_touched", "revoked_then_used"]);
    expect(out.excluded.tids_h).toEqual([hashTid(ember.tid), hashTid(revoked.tid)].sort());
    // A low finding's credential is not a lineage: only its cited events are kept.
    expect(out.excluded.lineage_h).toEqual([]);
  });

  it("teaches what a check still learning its baseline cites, and nothing a second ground accuses", () => {
    const call = office();
    const still = (over: Partial<Finding> = {}, facts: Finding["facts"] = {}): Finding =>
      citing([call], {
        rule_id: "V-005",
        state: "LEARNING",
        severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
        ...over,
        facts: { code: "SIGN_PAIR_NEW", learning: true, ...facts },
      });
    const kept = (f: Finding, events: EventRecord[] = [call]) =>
      learn(input({ events, findings: [f] })).excluded.tids_h.length;
    expect(kept(still())).toBe(0);
    const critical: Finding["severity"] = { floor: "critical", ceiling: "critical", assigned: "critical", reasons: [] };
    // A funds key's routine signer is still routine; any other Critical has a ground of its own.
    expect(kept(still({ severity: critical }, { funds_key: true }))).toBe(0);
    expect(kept(still({ severity: critical }))).toBe(1);
    // The state and the fact must both say so, and only of a check that fires on novelty alone.
    expect(kept(still({ state: "NEW" }))).toBe(1);
    expect(kept(still({}, { learning: false }))).toBe(1);
    expect(kept(still({}, { code: "SIGN_VOLUME_SPIKE" }))).toBe(1);
    expect(kept(still({ rule_id: "V-017a" }))).toBe(1);
    for (const fact of ["outside_org", "by_root", "hostile_source"])
      expect(kept(still({}, { [fact]: true })), fact).toBe(1);
    // What the call itself shows counts even where the finding does not repeat it.
    const root = { ...call, principal: { ...call.principal, type: "Root" as const } };
    const listed = { ...call, src: { ...call.src, ip_class: "known_bad" as const } };
    const outside = { ...call, principal: { ...call.principal, in_org: false, account: "999999999999" } };
    for (const e of [root, listed, outside]) expect(kept(still(), [e])).toBe(1);
    // One cited call this run did not read, and the finding proves nothing about the rest.
    const unread = office({ time: "2026-09-08T03:30:00.000Z" });
    const partly = { ...still(), evidence: [...still().evidence, ...citing([unread]).evidence] };
    expect(kept(partly)).toBe(1);
  });

  it("a same-day re-run teaches today minus the union of the day's exclusions", () => {
    const accused = fromNew();
    const first = learn(input({ events: [accused, office()], findings: [citing([accused])] }));
    // The re-run raises nothing (say, the finding was suppressed between the runs): the first run's exclusion holds.
    const rerun = learn(input({ run_id: RUN_B, events: [accused, office()], prior_index: first.index }));
    expect(rerun.index.runs).toEqual([RUN_A, RUN_B]);
    expect(rerun.index.tids_h).toEqual(first.index.tids_h);
    expect(rerun.index.lineage_h).toEqual([ALICE_KEY]);
    expect(rerun.excluded.tids_h).toEqual([]);
    expect(today(rerun)?.principal_net).toEqual({});
    // An index of another day unites nothing.
    const tomorrow = learn(input({ date: "2026-09-09", run_id: RUN_B, events: [accused], prior_index: first.index }));
    expect(tomorrow.index.runs).toEqual([RUN_B]);
    expect(tomorrow.roll.aggregates.daily["2026-09-09"]?.principal_net).toEqual({ [`${ALICE_H}|${NEW_NET}`]: 1 });
  });

  it("only a signed baseline.accept releases, and exactly its principal, dimension and value", () => {
    const accused = fromNew();
    const accept = (o: Partial<BaselineAccept>): BaselineAccept => ({
      principal_h: ALICE_H,
      dimension: "network",
      value: NEW_NET,
      cites: ["f-1"],
      reason: "the new office",
      expires_ms: NOW_MS + 86_400_000,
      ...o,
    });
    const released = learn(input({ events: [accused], findings: [citing([accused])], accepts: [accept({})] }));
    expect(released.events_released).toBe(1);
    const day = today(released);
    expect(day?.principal_net).toEqual({ [`${ALICE_H}|${NEW_NET}`]: 1 });
    // Nothing else the event carries is taught: not its region, its family, its hour, not the call itself.
    expect(day?.principal_regions).toEqual({});
    expect(day?.principal_family).toEqual({});
    expect(day?.principal_event).toEqual({});
    // The exclusion is still written: the release is the decision's, read again by every run.
    expect(released.excluded.tids_h).toEqual([hashTid(accused.tid)]);
    for (const other of [
      accept({ principal_h: OTHER_KEY }),
      accept({ value: OFFICE_NET }),
      accept({ dimension: "region", value: "us-east-1" }),
      accept({ expires_ms: NOW_MS }),
    ]) {
      const out = learn(input({ events: [accused], findings: [citing([accused])], accepts: [other] }));
      expect(today(out)?.principal_net).toEqual({});
    }
    const region = learn(
      input({
        events: [accused],
        findings: [citing([accused])],
        accepts: [accept({ dimension: "region", value: "us-east-1" })],
      }),
    );
    expect(today(region)?.principal_regions).toEqual({ [`${ALICE_H}|us-east-1`]: 1 });
    expect(today(region)?.principal_net).toEqual({});
  });

  it("a day too large to keep whole is saturated and teaches nothing", () => {
    const events = [office(), fromNew()];
    const out = learn(input({ events, findings: [citing([events[1] as EventRecord])], max_excluded: 0 }));
    expect(out.saturated).toBe(true);
    expect(out.index.saturated).toBe(true);
    expect(today(out)?.principal_event).toEqual({});
    // A bound index the trusted read could not read saturates the day too: its earlier exclusions are unknown.
    const unread = learn(input({ events, prior_unread: true }));
    expect(unread.saturated).toBe(true);
    expect(today(unread)?.principal_event).toEqual({});
    // A re-run of a saturated day stays saturated.
    const rerun = learn(input({ run_id: RUN_B, events, prior_index: out.index }));
    expect(rerun.saturated).toBe(true);
    expect(today(rerun)?.principal_event).toEqual({});
  });

  it("replay: day D raises PRINCIPAL_NEW_NETWORK on a stolen key, and day D+1 raises it again", () => {
    const estate = poisonedNetworkEstate();
    const previous = estate.aggregates == null ? null : BehavioralAggregates.parse(estate.aggregates);
    const nowD = "2026-09-08T06:00:00Z";
    const ruleRun = (aggregates: BehavioralAggregates | null, events: EventRecord[], now: string) => {
      const ctx = buildRuleCtx(
        RuleCtxInput.parse(
          baseInput({
            clock: { now },
            receipts: [...healthyReceipts(), receipt("flowlogs")],
            aggregates,
            scoped_history: scopedHistoryFor(aggregates, events),
            events,
          }),
        ),
      );
      return runEngine([V017A], ctx, "detect").findings;
    };
    const dayD = ruleRun(previous, estate.events ?? [], nowD);
    expect(dayD.map((f) => f.facts.code)).toEqual(["PRINCIPAL_NEW_NETWORK"]);
    const learned = learn(
      input({
        previous,
        events: estate.events ?? [],
        findings: dayD,
      }),
    );
    const nowD1 = "2026-09-09T06:00:00Z";
    const again = fromNew({ time: "2026-09-09T05:00:00.000Z" });
    const dayD1 = ruleRun(learned.roll.aggregates, [again], nowD1);
    expect(dayD1.map((f) => f.facts.code)).toEqual(["PRINCIPAL_NEW_NETWORK"]);
    // Without the learn step's exclusion, day D would have taught the network and day D+1 would be silent.
    const naive = learn(input({ previous, events: estate.events ?? [] }));
    expect(ruleRun(naive.roll.aggregates, [again], nowD1)).toEqual([]);
  });
});

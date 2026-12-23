import { describe, expect, it } from "vitest";
import { ACCOUNT, aggregates, event, evidence, finding, RUN_ID } from "../model/__fixtures__/samples.js";
import {
  type BehavioralAggregates,
  type EventPrincipal,
  type EventRecord,
  type EvidenceRecord,
  emptyDailyAggregate,
  type Finding,
} from "../model/index.js";
import { ODDITY_KINDS, ODDITY_LIMITS, type OddityKind, oddities } from "./oddities.js";
import { buildEvidenceStore, type EvidenceStore } from "./store.js";

// the oddity set HUNT reads. Each kind is found by code from the window's calls; the set is one row per
// lineage (a minted key's oddities are its first key's row) and at most 30 rows, ranked by jewel reach, privilege tier
// and lineage depth, so a flood of shallow, unprivileged oddities never pushes a deep or privileged lineage out; what
// the cap leaves out is counted.

const START = Date.parse("2026-09-08T06:00:00Z");
const FROM = "2026-09-08T06:00:00.000Z";
const TO = "2026-09-08T09:00:00.000Z";
const hex = (i: number): string => i.toString(16).padStart(32, "0");
let n = 0;
const tid = (): `t/${string}` => `t/00000000-0000-4000-8000-${(++n).toString(16).padStart(12, "0")}`;
let p = 0;
const actor = (over: Partial<EventPrincipal> = {}): Partial<EventPrincipal> => {
  p += 2;
  return { arn_h: hex(1000 + p), access_key_h: hex(1001 + p), handle: `user-${p}`, ...over };
};

function call(sec: number, name: string, who: Partial<EventPrincipal>, over: Partial<EventRecord> = {}): EventRecord {
  const base = event();
  const e = {
    ...base,
    tid: tid(),
    time: new Date(START + sec * 1000).toISOString(),
    event_source: "iam.amazonaws.com",
    event_name: name,
    read_only: true,
    request: {},
    resources: [],
    ...over,
    principal: { ...base.principal, ...who },
  } as EventRecord;
  if (over.response_ref === undefined) delete (e as { response_ref?: unknown }).response_ref;
  return e;
}

function storeOf(
  events: readonly EventRecord[],
  ev: EvidenceRecord[] = [],
  findings: Finding[] = [],
  aggs: BehavioralAggregates = aggregates(),
): EvidenceStore {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-09T00:00:00Z",
    horizon: "2026-09-09T00:00:00Z",
    evidence: ev,
    events,
    findings,
    history: { baseline: [], resolved: [] },
    aggregates: aggs,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
  });
}

const letters = (i: number): string =>
  String.fromCharCode(65 + (i % 26)) + String.fromCharCode(65 + Math.floor(i / 26));
const kindsOf = (events: EventRecord[]): OddityKind[][] =>
  oddities({ from: FROM, to: TO }, storeOf(events)).rows.map((r) => [...r.kinds]);

// The shapes, one actor each.
const burst = (who = actor(), at = 0): EventRecord[] =>
  Array.from({ length: 16 }, (_, i) => call(at + i * 20, "ListThings", who, { event_source: `svc${i}.amazonaws.com` }));
const script = (who = actor()): EventRecord[] =>
  Array.from({ length: 210 }, (_, i) => call(Math.floor(i / 2), "GetObject", who));
const agent = (who = actor()): EventRecord[] =>
  Array.from({ length: 50 }, (_, i) =>
    call(i * 15, `Describe${letters(i)}`, who, { event_source: `svc${i % 9}.amazonaws.com` }),
  );
const denied = (who = actor()): EventRecord[] => [
  ...Array.from({ length: 10 }, (_, i) =>
    call(i * 30, "AttachUserPolicy", who, { error_code: "AccessDenied", read_only: false }),
  ),
  call(600, "AttachUserPolicy", who, { read_only: false }),
];
const fanout = (who = actor()): EventRecord[] =>
  Array.from({ length: 4 }, (_, i) =>
    call(i * 600, "CreateUser", who, { read_only: false, lineage: { user_h: hex(5000 + n + i) } }),
  );
const sessions = (): EventRecord[] => {
  const role = hex(7777);
  return Array.from({ length: 5 }, (_, i) => {
    const session = { ...actor(), type: "AssumedRole" as const, session_issuer_h: role };
    const src = { ip_class: "unknown" as const, ip_h: hex(8000 + i), net_h: hex(8100 + (i % 3)) };
    return [0, 600].map((s) => call(s + i, "ListBuckets", session, { src }));
  }).flat();
};
const crossAccount = (): EventRecord[] => [
  call(
    0,
    "AssumeRole",
    { ...actor(), account: "999988887777", in_org: false },
    {
      event_source: "sts.amazonaws.com",
      response_ref: { access_key_h: hex(9000 + n) },
    },
  ),
];

describe("oddities", () => {
  it("finds each kind from the window's calls", () => {
    expect(kindsOf(burst())).toEqual([["breadth_burst"]]);
    expect(kindsOf(script())).toEqual([["machine_pace"]]);
    expect(kindsOf(agent())).toEqual([["agent_pace"]]);
    expect(kindsOf(denied())).toEqual([["denied_retry"]]);
    expect(kindsOf(fanout())).toEqual([["mint_fanout"]]);
    expect(kindsOf(sessions())).toEqual([["session_fanout"]]);
    expect(kindsOf(crossAccount())).toEqual([["cross_account"]]);
    const flagged = call(0, "ListUsers", actor());
    const lane = oddities({ from: FROM, to: TO, lane_unmatched: [flagged.tid] }, storeOf([flagged]));
    expect(lane.rows.map((r) => r.kinds)).toEqual([["lane_unmatched"]]);
  });

  it("finds a first use of a counted dimension on a call no rule fired on", () => {
    // The use's day and ten complete prior days on which this principal used only us-east-1.
    const who = actor();
    const daily: BehavioralAggregates["daily"] = {};
    for (let i = 0; i <= 10; i++) {
      const d = emptyDailyAggregate();
      d.drained[`${ACCOUNT}|us-east-1|identity`] = 1;
      d.days_complete[`${ACCOUNT}|us-east-1|identity`] = 1;
      if (i > 0) d.principal_regions[`${who.arn_h}|us-east-1`] = 3;
      daily[new Date(START - i * 86_400_000).toISOString().slice(0, 10)] = d;
    }
    const aggs = { ...aggregates(), warm_days: 10, daily };
    const use = call(0, "ListUsers", who, { region: "eu-west-1" });
    const set = oddities({ from: FROM, to: TO }, storeOf([use], [], [], aggs));
    expect(set.rows.map((r) => r.kinds)).toEqual([["first_use"]]);
    // A call a rule already fired on is not an oddity: the finding has it.
    const fired = {
      ...finding(),
      evidence: [
        { ref: use.tid, fields: ["event_name"], ahash_at_eval: finding().evidence[0]?.ahash_at_eval as string },
      ],
    } as Finding;
    expect(oddities({ from: FROM, to: TO }, storeOf([use], [], [fired], aggs)).rows).toEqual([]);
  });

  it("finds nothing below each bar, or outside the window", () => {
    expect(kindsOf(burst().slice(0, 14))).toEqual([]);
    expect(kindsOf(denied().slice(1))).toEqual([]);
    expect(kindsOf(fanout().slice(1))).toEqual([]);
    expect(kindsOf(sessions().slice(2))).toEqual([]);
    const late = burst(actor(), 4 * 3600);
    expect(kindsOf(late)).toEqual([]);
  });

  it("collapses a lineage to one row: a minted key's oddities are its first key's", () => {
    const root = actor();
    const child = actor();
    const mint = call(0, "CreateAccessKey", root, {
      read_only: false,
      response_ref: { access_key_h: child.access_key_h as string },
    });
    const set = oddities(
      { from: FROM, to: TO },
      storeOf([mint, ...burst(root, 10), ...agent({ ...child, arn_h: hex(4242) })]),
    );
    expect(set.rows).toHaveLength(1);
    expect(set.rows[0]).toMatchObject({ kinds: ["breadth_burst", "agent_pace"], depth: 1, principal: root.handle });
    expect(set.rows[0]?.refs.length).toBeLessThanOrEqual(ODDITY_LIMITS.refs_max);
  });

  it("keeps 30 rows, counts the rest, and ranks jewel reach, then tier, then depth above a flood", () => {
    const flood = Array.from({ length: 40 }, () => burst());
    // A deep lineage: a key minted from a key minted from a key, the last one bursting.
    const k = [actor(), actor(), actor()];
    const chain = [
      call(1, "CreateAccessKey", k[0] as Partial<EventPrincipal>, {
        read_only: false,
        response_ref: { access_key_h: k[1]?.access_key_h as string },
      }),
      call(2, "CreateAccessKey", k[1] as Partial<EventPrincipal>, {
        read_only: false,
        response_ref: { access_key_h: k[2]?.access_key_h as string },
      }),
      ...burst(k[2], 3000),
    ];
    // A privileged principal: V-041 says admin.
    const admin = actor();
    const record = { ...evidence(), material: { Arn_h: admin.arn_h } } as EvidenceRecord;
    const tier = {
      ...finding(),
      rule_id: "V-041",
      facts: { privilege: "admin" },
      evidence: [{ ref: record.eid, fields: ["material.Arn_h"], ahash_at_eval: record.ahash }],
    } as Finding;
    const store = storeOf([...flood.flat(), ...chain, ...burst(admin, 6000)], [record], [tier]);
    const set = oddities({ from: FROM, to: TO }, store);
    expect(set).toMatchObject({ total: 42, dropped: 12 });
    expect(set.rows).toHaveLength(ODDITY_LIMITS.rows_max);
    expect(set.rows[0]).toMatchObject({ tier: "admin", principal: admin.handle });
    expect(set.rows[1]).toMatchObject({ depth: 2, principal: k[0]?.handle });
    // Jewel reach outranks both.
    const last = set.rows[set.rows.length - 1]?.lineage as string;
    const reach = oddities({ from: FROM, to: TO, jewel_reach: { [last]: 1 } }, store);
    expect(reach.rows[0]?.lineage).toBe(last);
  });

  it("is the same whatever order the store got its records in, and lists only closed kinds", () => {
    const events = [...burst(), ...denied(), ...fanout(), ...sessions()];
    const a = oddities({ from: FROM, to: TO }, storeOf(events));
    const b = oddities({ from: FROM, to: TO }, storeOf([...events].reverse()));
    expect(b).toEqual(a);
    for (const r of a.rows) for (const k of r.kinds) expect(ODDITY_KINDS).toContain(k);
  });
});

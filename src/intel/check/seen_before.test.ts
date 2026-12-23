import { describe, expect, it } from "vitest";
import { ACCOUNT, event, finding, KEY_ID, RUN_ID } from "../../model/__fixtures__/samples.js";
import { type BehavioralAggregates, type DailyAggregate, emptyDailyAggregate } from "../../model/aggregates.js";
import type { EventRecord } from "../../model/event.js";
import { type Finding, findingIdFor } from "../../model/finding.js";
import { sha256Hex } from "../../model/primitives.js";
import type { CollectorReceipt } from "../../model/receipt.js";
import type { OddityRow } from "../oddities.js";
import { buildEvidenceStore, type EvidenceStore } from "../store.js";
import { checkSeenBefore, SEEN_BEFORE_MIN_DAYS, type SeenBeforeClaim } from "./seen_before.js";

// `seen_before` counts complete days with the value before the earliest finding or oddity on the principal,
// on network and on the AWS-recorded fingerprint, and needs at least five of them.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (c: string): string => c.repeat(32);
const U7 = h("1");
const K7 = h("5");
const NET = h("c");
const NET_NEW = h("d");
const REGIONS = ["us-east-1"];
const USE_DAY = "2026-09-08";
const dayAgo = (i: number): string =>
  new Date(Date.parse(`${USE_DAY}T00:00:00Z`) - i * 86_400_000).toISOString().slice(0, 10);

const CONN = {
  tls: "TLSv1.3",
  cipher: "TLS_AES_128_GCM_SHA256",
  host: "regional",
  vpce: false,
  key: "long_term",
  console: false,
};

function ev(n: number, time: string, over: Partial<EventRecord> = {}): EventRecord {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      time,
      event_name: "ListUsers",
      read_only: true,
      request: {},
      response_ref: undefined,
      resources: [],
      src: { ip_class: "unknown", ip_h: h("8"), net_h: NET },
      conn: CONN,
      ...over,
      principal: { ...base.principal, arn_h: U7, handle: "user-7", access_key_h: K7 },
    }),
  ) as EventRecord;
}

const USE = ev(1, `${USE_DAY}T08:00:00.000Z`);
// One held call a day on days 1..10 before the use, same network and fingerprint.
const PRIOR = Array.from({ length: 10 }, (_, i) => ev(100 + i, `${dayAgo(i + 1)}T12:00:00.000Z`));

function day(withNet: boolean, complete = true): DailyAggregate {
  const d = emptyDailyAggregate();
  for (const r of REGIONS) {
    d.drained[`${ACCOUNT}|${r}|identity`] = 1;
    if (complete) d.days_complete[`${ACCOUNT}|${r}|identity`] = 1;
  }
  if (withNet) d.principal_net[`${U7}|${NET}`] = 3;
  return d;
}
function aggs(netDays = 10, incomplete: number[] = []): BehavioralAggregates {
  const daily: Record<string, DailyAggregate> = {};
  for (let i = 1; i <= 10; i++) daily[dayAgo(i)] = day(i <= netDays, !incomplete.includes(i));
  return { fingerprint_key_id: KEY_ID, warm_days: 10, daily };
}

function findingOnU7(firstSeen: string, ref = USE.tid): Finding {
  const fp = sha256Hex(`V-017a|${firstSeen}`);
  return {
    ...finding(),
    fingerprint: fp,
    finding_id: findingIdFor(fp),
    rule_id: "V-017a",
    first_seen: firstSeen,
    last_seen: firstSeen,
    evidence: [{ ref, fields: ["principal.arn_h"], ahash_at_eval: sha256Hex("x") }],
    resources: [{ handle: "res-2", type: "AWS::IAM::User", asset_class: "identity" }],
  };
}

function receipt(region: string): CollectorReceipt {
  return {
    collector: "cloudtrail-events",
    account: ACCOUNT,
    region,
    status: "OK",
    pages: 1,
    next_token_exhausted: true,
    items: 1,
    bytes: 1,
    api_calls: 1,
    duration_ms: 1,
    errors: [],
    controls: [],
    expected_actions_denied: [],
  } as CollectorReceipt;
}

interface Opts {
  events?: EventRecord[];
  findings?: Finding[];
  aggs?: BehavioralAggregates | null;
  resolved?: { fingerprint: string; resolved_at: string; principal_h?: string }[];
  baseline?: Finding[];
}
function storeWith(o: Opts = {}): EvidenceStore {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-08T09:10:00Z",
    horizon: "2026-09-08T09:00:00Z",
    evidence: [],
    events: o.events ?? [USE, ...PRIOR],
    findings: o.findings ?? [],
    history: { baseline: o.baseline ?? [], resolved: o.resolved ?? [] },
    aggregates: o.aggs === undefined ? aggs() : o.aggs,
    coverage: {
      receipts: REGIONS.map(receipt),
      controls: [],
      regions_by_account: { [ACCOUNT]: REGIONS },
      clusters: [],
    },
  });
}

const claim = (dimension: SeenBeforeClaim["dimension"], value = USE.tid): SeenBeforeClaim => ({
  t: "seen_before",
  principal: "user-7",
  dimension,
  value,
});

describe("seen_before", () => {
  it("confirms network and fingerprint over the complete clean days before the use, with the count", () => {
    const store = storeWith();
    const net = checkSeenBefore(claim("network"), store);
    expect(net.status).toBe("confirmed");
    expect(net.days).toBe(10);
    expect(net.of_days).toBe(30);
    expect(net.cites[0]?.ref).toBe(USE.tid);
    const fp = checkSeenBefore(claim("fingerprint"), store);
    expect(fp.status).toBe("confirmed");
    expect(fp.days).toBe(10);
    expect(fp.cites.map((c) => c.ref)).toContain(PRIOR[0]?.tid);
  });

  it("counts only days before the earliest finding on the principal: a slow attacker earns nothing", () => {
    // A finding on user-7 three days before the use: only days 4..10 are clean.
    const store = storeWith({ findings: [findingOnU7(`${dayAgo(3)}T10:00:00.000Z`, PRIOR[2]?.tid)] });
    const r = checkSeenBefore(claim("network"), store);
    expect(r.days).toBe(7);
    expect(r.cutoff).toBe(`${dayAgo(3)}T10:00:00.000Z`);
    // A finding six days back leaves four clean days: below the minimum, so undecidable.
    const late = storeWith({ findings: [findingOnU7(`${dayAgo(6)}T10:00:00.000Z`, PRIOR[5]?.tid)] });
    const s = checkSeenBefore(claim("fingerprint"), late);
    expect(s.days).toBe(SEEN_BEFORE_MIN_DAYS - 1);
    expect(s.status).toBe("undecidable");
  });

  // A mark from before the 30-day window was dropped, so a key flagged 45 days ago and still open read all 30 days as
  // clean history. It is clamped to the window's start: no day is clean.
  it("counts no day clean when a finding on the principal first seen before the window is still open", () => {
    const old = findingOnU7(`${dayAgo(45)}T10:00:00.000Z`, PRIOR[2]?.tid);
    for (const store of [storeWith({ findings: [old] }), storeWith({ baseline: [old] })]) {
      for (const dim of ["network", "fingerprint"] as const) {
        const r = checkSeenBefore(claim(dim), store);
        expect(r.days, dim).toBe(0);
        expect(r.status, dim).toBe("undecidable");
      }
    }
  });

  // An earlier board's finding names its resources by that run's handles: this run may hold the same number for the
  // principal asked about. Only what both runs share (a call it cites, the keyed principal in its facts) puts it on him.
  it("puts an earlier board's finding on the principal by what it cites, never by its handle in this run's table", () => {
    const earlier = {
      ...findingOnU7(`${dayAgo(3)}T10:00:00.000Z`, "t/6c1d2e3f-4051-4a62-8b73-0000000000ff"),
      resources: [{ handle: "user-7", type: "AWS::IAM::User", asset_class: "identity" }],
    } as Finding;
    expect(checkSeenBefore(claim("network"), storeWith({ baseline: [earlier] })).days).toBe(10);
    const keyedOn = { ...earlier, facts: { ...earlier.facts, principal_h: U7 } } as Finding;
    expect(checkSeenBefore(claim("network"), storeWith({ baseline: [keyedOn] })).days).toBe(7);
  });

  it("counts no day clean when a finding on the principal was resolved in the window, since its start is unknown", () => {
    const resolved = [{ fingerprint: "f".repeat(64), resolved_at: `${dayAgo(2)}T00:00:00.000Z`, principal_h: U7 }];
    const r = checkSeenBefore(claim("network"), storeWith({ resolved }));
    expect(r.days).toBe(0);
    expect(r.status).toBe("undecidable");
    const other = [{ fingerprint: "f".repeat(64), resolved_at: `${dayAgo(2)}T00:00:00.000Z`, principal_h: h("2") }];
    expect(checkSeenBefore(claim("network"), storeWith({ resolved: other })).days).toBe(10);
  });

  it("counts only days before the earliest oddity on the principal", () => {
    const row: OddityRow = {
      lineage: "l1",
      principal: "user-7",
      kinds: ["first_use"],
      refs: [PRIOR[1]?.tid as `t/${string}`],
      jewel_reach: 0,
      tier: "unknown",
      depth: 0,
      calls: "1",
      first_at: `${dayAgo(2)}T12:00:00.000Z`,
      last_at: `${dayAgo(2)}T12:00:00.000Z`,
    } as unknown as OddityRow;
    const r = checkSeenBefore(claim("network"), storeWith(), { oddities: [row] });
    expect(r.days).toBe(8);
  });

  it("skips incomplete days and needs five of them", () => {
    const r = checkSeenBefore(claim("network"), storeWith({ aggs: aggs(10, [1, 2, 3, 4, 5, 6]) }));
    expect(r.days).toBe(4);
    expect(r.status).toBe("undecidable");
    expect(checkSeenBefore(claim("network"), storeWith({ aggs: aggs(4) })).status).toBe("undecidable");
    expect(checkSeenBefore(claim("network"), storeWith({ aggs: null })).reason).toBe("BASELINE_STARVED");
  });

  it("a new network or a different fingerprint is not seen before", () => {
    const fresh = ev(2, `${USE_DAY}T08:30:00.000Z`, { src: { ip_class: "unknown", ip_h: h("9"), net_h: NET_NEW } });
    const other = ev(3, `${USE_DAY}T08:40:00.000Z`, { conn: { ...CONN, tls: "TLSv1.2" } } as Partial<EventRecord>);
    const store = storeWith({ events: [USE, fresh, other, ...PRIOR] });
    expect(checkSeenBefore(claim("network", fresh.tid), store).days).toBe(0);
    expect(checkSeenBefore(claim("fingerprint", other.tid), store).days).toBe(0);
    expect(checkSeenBefore(claim("fingerprint", other.tid), store).status).toBe("undecidable");
  });

  it("rejects a value event that is not the principal's own successful authenticated call", () => {
    const failed = ev(4, `${USE_DAY}T08:50:00.000Z`, { error_code: "AccessDenied" });
    const store = storeWith({ events: [USE, failed, ...PRIOR] });
    expect(checkSeenBefore(claim("network", failed.tid), store)).toMatchObject({
      status: "rejected",
      reason: "MISMATCH",
    });
  });

  it("is undecidable when the fingerprint was not fully recorded", () => {
    const bare = ev(5, `${USE_DAY}T08:55:00.000Z`, { conn: undefined });
    const store = storeWith({ events: [USE, bare, ...PRIOR] });
    expect(checkSeenBefore(claim("fingerprint", bare.tid), store).reason).toBe("FIELD_ABSENT");
  });
});

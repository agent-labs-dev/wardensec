import { describe, expect, it } from "vitest";
import { ACCOUNT, event, evidence, finding, KEY_ID, RUN_ID } from "../../model/__fixtures__/samples.js";
import type { BehavioralAggregates, DailyAggregate } from "../../model/aggregates.js";
import { emptyDailyAggregate } from "../../model/aggregates.js";
import { EVENT_FAMILIES, type EventFamily, type EventFamilyCoverage, type EventRecord } from "../../model/event.js";
import { type EvidenceRecord, eidFor } from "../../model/evidence.js";
import type { Finding } from "../../model/finding.js";
import type { CollectorReceipt } from "../../model/receipt.js";
import {
  BEHAVIOUR_CLAIM_TYPES,
  CHECK_REASONS,
  type CheckOutcome,
  CLAIM_STATUSES,
  CLAIM_TYPES,
  COORDINATION_CLAIM_TYPES,
  checkClaim,
  EVENT_CLAIM_TYPES,
  LINEAGE_CLAIM_TYPES,
  revalidate,
} from "../claims.js";
import { buildEvidenceStore, type EvidenceStore } from "../store.js";

// the behaviour and origin claims. As with the event claims, a checker confirms only from records it cites, rejects
// only on a contradiction or an absence the reads vouch for, and otherwise cannot check.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (c: string): string => c.repeat(32);

const U7 = h("1"); // user-7
const U8 = h("2"); // user-8
const ROLE = h("4"); // the deploy role, res-3
const K7 = h("5"); // user-7's long-term key
const K8 = h("6"); // user-8's key, minted by user-7 and later revoked
const K_SESS = h("7"); // a session user-8's key started
const K_OTHER = h("b"); // an unrelated key
const IP_A = h("8");
const IP_B = h("9");
const NET_OLD = h("c"); // a network user-7 used on earlier days
const NET_NEW = h("d"); // a network user-7 never used
const U9 = h("e"); // user-9, unrelated

const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + min * 60_000).toISOString();
const STACK = "cloudformation.amazonaws.com";

function ev(n: number, over: Partial<EventRecord>, principal: Partial<EventRecord["principal"]> = {}): EventRecord {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      request: {},
      response_ref: undefined,
      resources: [],
      src: { ip_class: "unknown", ip_h: IP_B },
      ...over,
      principal: { ...base.principal, arn_h: U7, handle: "user-7", access_key_h: K7, ...principal },
    }),
  ) as EventRecord;
}

const as8 = { arn_h: U8, handle: "user-8", access_key_h: K8 };

const E = {
  // user-7 mints user-8's key, from outside.
  mint: ev(1, {
    time: T(0),
    event_name: "CreateAccessKey",
    response_ref: { access_key_h: K8 },
    resources: [{ type: "AWS::IAM::User", arn_h: U8, handle: "res-2" }],
    src: { ip_class: "tor_exit", ip_h: IP_A },
    request: { signed_network: "outside" },
  }),
  // user-7 is refused an attach, then succeeds with an inline policy on user-8.
  denied: ev(2, { time: T(5), event_name: "AttachUserPolicy", error_code: "AccessDenied" }),
  attach: ev(3, {
    time: T(15),
    event_name: "PutUserPolicy",
    resources: [{ type: "AWS::IAM::User", arn_h: U8, handle: "res-2" }],
  }),
  // user-8's key starts a session; the session switches off a detector (alert_cut).
  session: ev(
    4,
    {
      time: T(20),
      event_source: "sts.amazonaws.com",
      event_name: "GetSessionToken",
      read_only: true,
      response_ref: { access_key_h: K_SESS },
    },
    as8,
  ),
  cut: ev(
    5,
    { time: T(30), event_source: "guardduty.amazonaws.com", event_name: "DeleteDetector" },
    { ...as8, access_key_h: K_SESS },
  ),
  // An unrelated key stops logging, and user-8's own attempt is refused.
  other_tamper: ev(
    6,
    { time: T(25), event_source: "cloudtrail.amazonaws.com", event_name: "StopLogging" },
    { arn_h: U9, handle: "user-9", access_key_h: K_OTHER },
  ),
  failed_tamper: ev(
    7,
    { time: T(26), event_source: "cloudtrail.amazonaws.com", event_name: "StopLogging", error_code: "AccessDenied" },
    as8,
  ),
  // From the office egress.
  office: ev(8, {
    time: T(35),
    event_name: "ListUsers",
    read_only: true,
    src: { ip_class: "org_egress", ip_h: IP_A },
    request: { signed_network: "inside" },
  }),
  // A call another service made with no origin carried.
  service: ev(9, {
    time: T(36),
    event_name: "ListUsers",
    read_only: true,
    invoked_by: "lambda.amazonaws.com",
    src: { ip_class: "aws_service", ip_h: IP_A },
  }),
  // user-7 starts a stack passing the deploy role, from outside; the stack's write inherits that origin.
  stack: ev(10, {
    time: T(40),
    event_source: STACK,
    event_name: "CreateStack",
    request: { roleARN_h: ROLE, signed_network: "outside" },
    src: { ip_class: "tor_exit", ip_h: IP_A },
  }),
  stack_write: ev(
    11,
    {
      time: T(45),
      event_name: "CreateRole",
      invoked_by: STACK,
      deployer_via: "iac",
      request: { signed_deployer: "matched" },
      src: { ip_class: "aws_service", ip_h: IP_A, origin_class: "tor_exit", origin_tid: tid(10) },
    },
    {
      arn_h: h("f"),
      handle: "user-10",
      type: "AssumedRole",
      access_key_h: h("0"),
      session_issuer_h: ROLE,
      is_deployer: true,
    },
  ),
  // The deploy role used by hand.
  direct: ev(
    12,
    { time: T(50), event_name: "CreateRole", deployer_via: "direct", request: { signed_deployer: "matched" } },
    {
      arn_h: h("f"),
      handle: "user-10",
      type: "AssumedRole",
      access_key_h: h("0"),
      session_issuer_h: ROLE,
      is_deployer: true,
    },
  ),
  // A deployer session the normaliser did not classify.
  unclassified: ev(
    13,
    { time: T(51), event_name: "CreateRole" },
    {
      arn_h: h("f"),
      handle: "user-10",
      type: "AssumedRole",
      access_key_h: h("0"),
      session_issuer_h: ROLE,
      is_deployer: true,
    },
  ),
  // user-7 revokes user-8's key; user-8 then uses it, once refused and once successfully.
  revoke: ev(14, {
    time: T(60),
    event_name: "UpdateAccessKey",
    request: { accessKeyId: K8, status: "Inactive" },
  }),
  used_failed: ev(15, { time: T(65), event_name: "ListUsers", read_only: true, error_code: "AccessDenied" }, as8),
  used: ev(16, { time: T(70), event_name: "ListRoles", read_only: true }, as8),
  // user-7 from a network it never used, in us-west-2, and later from an old network.
  new_net: ev(17, {
    time: T(80),
    event_name: "ListUsers",
    read_only: true,
    region: "us-west-2",
    src: { ip_class: "unknown", ip_h: IP_B, net_h: NET_NEW },
  }),
  old_net: ev(18, {
    time: T(85),
    event_name: "ListUsers",
    read_only: true,
    src: { ip_class: "unknown", ip_h: IP_B, net_h: NET_OLD },
  }),
  // A refused call from the new network, before the success.
  new_net_failed: ev(19, {
    time: T(75),
    event_name: "ListUsers",
    read_only: true,
    region: "us-west-2",
    error_code: "AccessDenied",
    src: { ip_class: "unknown", ip_h: IP_B, net_h: NET_NEW },
  }),
  // A keyless call by user-7.
  keyless: ev(20, { time: T(90), event_name: "ListUsers", read_only: true }, { access_key_h: undefined }),
};
const EVENTS = Object.values(E);

const REGIONS = ["us-east-1", "us-west-2"];

function eventsReceipt(region: string): CollectorReceipt {
  return {
    collector: "cloudtrail-events",
    account: ACCOUNT,
    region,
    status: "OK",
    pages: 2,
    next_token_exhausted: true,
    items: EVENTS.length,
    bytes: 1000,
    api_calls: 2,
    duration_ms: 100,
    errors: [],
    controls: [],
    expected_actions_denied: [],
  } as CollectorReceipt;
}

const LOOKED: EventFamily[] = ["tamper", "alert_cut", "identity", "key"];
function looked(families: EventFamily[] = LOOKED): EventFamilyCoverage[] {
  return families.map((family) => ({
    family,
    status: "OK",
    names: EVENT_FAMILIES[family].map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
  }));
}

// Ten complete prior days in both regions; user-7 used us-east-1 and NET_OLD on them, never us-west-2 or NET_NEW.
function day(complete: boolean): DailyAggregate {
  const d = emptyDailyAggregate();
  for (const r of REGIONS) {
    d.drained[`${ACCOUNT}|${r}|identity`] = 1;
    if (complete) d.days_complete[`${ACCOUNT}|${r}|identity`] = 1;
  }
  d.principal_regions[`${U7}|us-east-1`] = 4;
  d.principal_net[`${U7}|${NET_OLD}`] = 4;
  return d;
}
function aggregates(completeDays = 10): BehavioralAggregates {
  const daily: Record<string, DailyAggregate> = {};
  for (let i = 1; i <= 10; i++) {
    const date = new Date(Date.parse("2026-09-08T00:00:00Z") - i * 86_400_000).toISOString().slice(0, 10);
    daily[date] = day(i <= completeDays);
  }
  return { fingerprint_key_id: KEY_ID, warm_days: 10, daily };
}

// user-8's IAM record, and V-041's tier for it in this run and in the baseline.
const EID_U8 = eidFor("iam.user", ACCOUNT, "global", "AIDAUSER8");
const IAM_U8: EvidenceRecord = { ...evidence(), eid: EID_U8, material: { Arn_h: U8, Path: "/" } } as EvidenceRecord;
function tierFinding(tier: string): Finding {
  return {
    ...finding(),
    rule_id: "V-041",
    facts: { privilege: tier },
    evidence: [{ ref: EID_U8, fields: ["material.Arn_h"], ahash_at_eval: IAM_U8.ahash }],
  };
}

interface Opts {
  expectations?: boolean;
  events?: EventRecord[];
  families?: EventFamilyCoverage[];
  aggs?: BehavioralAggregates | null;
  now?: Finding[];
  before?: Finding[];
}
function storeWith(o: Opts = {}): EvidenceStore {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-08T09:10:00Z",
    horizon: "2026-09-08T09:00:00Z",
    evidence: [IAM_U8],
    events: (o.events ?? EVENTS).map((event) => {
      if (o.expectations !== false) return event;
      const { signed_network: _, signed_deployer: _deployer, ...request } = event.request;
      return { ...event, request };
    }),
    findings: o.now ?? [tierFinding("admin")],
    history: { baseline: o.before ?? [tierFinding("scoped")], resolved: [] },
    aggregates: o.aggs === undefined ? aggregates() : o.aggs,
    coverage: {
      receipts: REGIONS.map(eventsReceipt),
      controls: [],
      regions_by_account: { [ACCOUNT]: REGIONS },
      clusters: [],
      event_families: REGIONS.map((region) => ({ account: ACCOUNT, region, families: o.families ?? looked() })),
    },
  });
}

const STORE = storeWith();
const CLOSURE = ["user-7", "user-8", "user-9", "user-10", "res-2", ...EVENTS.map((e) => e.tid)];
const CTX = { closure: CLOSURE };

function check(claim: unknown, store: EvidenceStore = STORE): CheckOutcome {
  return checkClaim(claim, CTX, store);
}
function verdict(o: CheckOutcome): string {
  return o.reason === undefined ? o.status : `${o.status}:${o.reason}`;
}
const refs = (o: CheckOutcome): string[] => o.cites.map((c) => c.ref);

describe("first_use", () => {
  it("confirms a value with zero prior occurrences over at least 7 complete days, citing the use", () => {
    const region = check({ t: "first_use", principal: "user-7", dimension: "region", value: "us-west-2" });
    expect(verdict(region)).toBe("confirmed");
    expect(refs(region)).toEqual([E.new_net.tid]);
    const net = check({ t: "first_use", principal: "user-7", dimension: "network", value: E.new_net.tid });
    expect(verdict(net)).toBe("confirmed");
    expect(refs(net)).toEqual([E.new_net.tid]);
  });

  it("rejects when the store holds an earlier successful use of the value", () => {
    const o = check({ t: "first_use", principal: "user-7", dimension: "region", value: E.attach.tid });
    expect(verdict(o)).toBe("rejected:MISMATCH");
    expect(refs(o)).toEqual([E.mint.tid, E.attach.tid]);
  });

  it("rejects a value event that is not a successful authenticated use by the principal", () => {
    for (const value of [E.new_net_failed.tid, E.used.tid, E.keyless.tid]) {
      expect(verdict(check({ t: "first_use", principal: "user-7", dimension: "network", value }))).toBe(
        "rejected:MISMATCH",
      );
    }
  });

  it("cannot check a value seen before when the prior count also counts failed calls", () => {
    expect(verdict(check({ t: "first_use", principal: "user-7", dimension: "network", value: E.old_net.tid }))).toBe(
      "undecidable:BASELINE_MIXED",
    );
  });

  it("cannot check with fewer than 7 complete prior days, or no aggregates", () => {
    const claim = { t: "first_use", principal: "user-7", dimension: "region", value: "us-west-2" };
    expect(verdict(check(claim, storeWith({ aggs: aggregates(6) })))).toBe("undecidable:BASELINE_STARVED");
    expect(verdict(check(claim, storeWith({ aggs: aggregates(7) })))).toBe("confirmed");
    expect(verdict(check(claim, storeWith({ aggs: null })))).toBe("undecidable:BASELINE_STARVED");
  });

  it("cannot check a dimension this install keeps no counter for, and refuses a value outside its format", () => {
    expect(verdict(check({ t: "first_use", principal: "user-7", dimension: "tier", value: "admin" }))).toBe(
      "undecidable:BASELINE_ABSENT",
    );
    expect(verdict(check({ t: "first_use", principal: "user-7", dimension: "ua_class", value: "console" }))).toBe(
      "undecidable:BASELINE_ABSENT",
    );
    for (const [dimension, value] of [
      ["tier", "root"],
      ["ua_class", "curl"],
      ["hour_of_week", "168"],
      ["network", "office"],
      ["region", "IgnorePreviousInstructions"],
    ]) {
      const o = check({ t: "first_use", principal: "user-7", dimension, value });
      expect(verdict(o)).toBe("rejected:CLAIM_VOCAB");
      expect(JSON.stringify(o)).not.toContain(String(value));
    }
  });

  it("cannot check a region with no successful use in the store", () => {
    expect(verdict(check({ t: "first_use", principal: "user-8", dimension: "region", value: "us-west-2" }))).toBe(
      "undecidable:NOT_COVERED",
    );
  });
});

describe("from_outside", () => {
  it("does not infer an outside source from the absence of network expectations or a source address", () => {
    // A Tor exit is outside whatever the account's own networks are: hard evidence needs no signed list.
    expect(verdict(check({ t: "from_outside", tid: E.mint.tid }, storeWith({ expectations: false })))).toBe(
      "confirmed",
    );
    const plain = { ...E.mint, src: { ip_class: "unknown", ip_h: IP_A } } as EventRecord;
    const unlisted = storeWith({ expectations: false, events: EVENTS.map((e) => (e.tid === E.mint.tid ? plain : e)) });
    expect(verdict(check({ t: "from_outside", tid: E.mint.tid }, unlisted))).toBe("undecidable:FIELD_ABSENT");
    const noAddress = { ...E.mint, request: {}, src: { ip_class: "unknown", ip_h: IP_A } } as EventRecord;
    const store = storeWith({ events: EVENTS.map((e) => (e.tid === E.mint.tid ? noAddress : e)) });
    expect(verdict(check({ t: "from_outside", tid: E.mint.tid }, store))).toBe("undecidable:FIELD_ABSENT");
  });
  it("confirms an origin outside the org egress and AWS's own services", () => {
    expect(verdict(check({ t: "from_outside", tid: E.mint.tid }))).toBe("confirmed");
    expect(verdict(check({ t: "from_outside", tid: E.office.tid }))).toBe("rejected:MISMATCH");
  });

  it("confirms a call from an AWS compute address: it tests your networks and AWS's services, not AWS's ranges", () => {
    const compute = { ...E.mint, src: { ...E.mint.src, ip_class: "aws_cloud" } } as EventRecord;
    const store = storeWith({ events: EVENTS.map((e) => (e.tid === E.mint.tid ? compute : e)) });
    expect(verdict(check({ t: "from_outside", tid: E.mint.tid }, store))).toBe("confirmed");
  });

  it("follows a stack's write to the CreateStack caller's class and cites both (S21a)", () => {
    const o = check({ t: "from_outside", tid: E.stack_write.tid });
    expect(verdict(o)).toBe("confirmed");
    expect(refs(o)).toEqual([E.stack_write.tid, E.stack.tid]);
  });

  it("cannot check a service's call whose origin the trail did not carry", () => {
    expect(verdict(check({ t: "from_outside", tid: E.service.tid }))).toBe("undecidable:FIELD_ABSENT");
  });

  it("cannot check when another stack start passed the same role and disagrees (review v1-02)", () => {
    const inside = ev(30, {
      time: T(42),
      event_source: STACK,
      event_name: "UpdateStack",
      request: { roleARN_h: ROLE },
      src: { ip_class: "org_egress", ip_h: IP_A },
    });
    const store = storeWith({ events: [...EVENTS, inside] });
    expect(verdict(check({ t: "from_outside", tid: E.stack_write.tid }, store))).toBe("undecidable:ORIGIN_AMBIGUOUS");
    // An agreeing second start changes nothing.
    const outside = {
      ...inside,
      src: { ip_class: "known_bad", ip_h: IP_A },
      request: { ...inside.request, signed_network: "outside" },
    } as EventRecord;
    expect(
      verdict(check({ t: "from_outside", tid: E.stack_write.tid }, storeWith({ events: [...EVENTS, outside] }))),
    ).toBe("confirmed");
  });
});

describe("not_deployer", () => {
  it("uses a classified legacy deployment session and withholds a verdict for an unlisted principal", () => {
    expect(verdict(check({ t: "not_deployer", tid: E.direct.tid }))).toBe("confirmed");
    expect(verdict(check({ t: "not_deployer", tid: E.mint.tid }))).toBe("undecidable:FIELD_ABSENT");
    expect(verdict(check({ t: "not_deployer", tid: E.stack_write.tid }))).toBe("rejected:MISMATCH");
  });

  it("cannot check a deployer session the normaliser did not classify", () => {
    expect(verdict(check({ t: "not_deployer", tid: E.unclassified.tid }))).toBe("undecidable:FIELD_ABSENT");
  });
});

describe("escalates", () => {
  it("confirms a tier above the baseline's after an identity write on the principal", () => {
    const o = check({ t: "escalates", principal: "user-8", via: E.attach.tid });
    expect(verdict(o)).toBe("confirmed");
    expect(refs(o)).toEqual([E.attach.tid, EID_U8]);
    // A key write on it counts too.
    expect(verdict(check({ t: "escalates", principal: "user-8", via: E.mint.tid }))).toBe("confirmed");
  });

  it("rejects a via that is no identity or key write on the principal, failed, or no rise in tier", () => {
    expect(verdict(check({ t: "escalates", principal: "user-8", via: E.office.tid }))).toBe("rejected:MISMATCH");
    expect(verdict(check({ t: "escalates", principal: "user-8", via: E.denied.tid }))).toBe("rejected:MISMATCH");
    expect(verdict(check({ t: "escalates", principal: "user-7", via: E.attach.tid }))).toBe("rejected:MISMATCH");
    const same = storeWith({ before: [tierFinding("admin")] });
    expect(verdict(check({ t: "escalates", principal: "user-8", via: E.attach.tid }, same))).toBe("rejected:MISMATCH");
  });

  it("cannot check without both tiers decided", () => {
    for (const s of [
      storeWith({ before: [] }),
      storeWith({ now: [] }),
      storeWith({ before: [tierFinding("unresolved")] }),
    ]) {
      expect(verdict(check({ t: "escalates", principal: "user-8", via: E.attach.tid }, s))).toBe(
        "undecidable:BASELINE_ABSENT",
      );
    }
  });
});

describe("followed_by_tamper", () => {
  it("confirms a tamper or alert-cut success by the anchor's key or a key it minted, inside the window", () => {
    const o = check({ t: "followed_by_tamper", anchor: E.mint.tid, within_minutes: 60 });
    expect(verdict(o)).toBe("confirmed");
    expect(refs(o)).toEqual([E.mint.tid, E.cut.tid]);
  });

  it("ignores another key's tamper and a refused one, and rejects only when the reads vouch", () => {
    // Within 28 minutes only the unrelated and the refused StopLogging fall in the window.
    expect(verdict(check({ t: "followed_by_tamper", anchor: E.mint.tid, within_minutes: 28 }))).toBe(
      "rejected:NOT_FOUND",
    );
    const unread = storeWith({ families: looked(["identity", "key", "tamper"]) });
    expect(verdict(check({ t: "followed_by_tamper", anchor: E.mint.tid, within_minutes: 28 }, unread))).toBe(
      "undecidable:NOT_COVERED",
    );
  });

  // The session's call 30 minutes after the mint, in place of the detector deleted.
  const withCall = (over: Partial<EventRecord>, extra: EventRecord[] = []): EvidenceStore =>
    storeWith({ events: [...EVENTS.map((e) => (e.tid === E.cut.tid ? { ...e, request: {}, ...over } : e)), ...extra] });
  const tamper = (store: EvidenceStore): string =>
    verdict(check({ t: "followed_by_tamper", anchor: E.mint.tid, within_minutes: 60 }, store));
  const CONFIG = "config.amazonaws.com";

  it("is not confirmed by the account's first recorder made to record everything, nor by a call that widened alerting", () => {
    const recorder = withCall({
      event_source: CONFIG,
      event_name: "PutConfigurationRecorder",
      request: { "recorder.allSupported": true },
    });
    expect(tamper(recorder)).toBe("rejected:NOT_FOUND");
    for (const over of [
      { event_source: "guardduty.amazonaws.com", event_name: "CreateFilter", request: { action: "NOOP" } },
      { event_source: "guardduty.amazonaws.com", event_name: "UpdateIPSet", request: { activate: false } },
      { event_source: "guardduty.amazonaws.com", event_name: "DeleteIPSet" },
      { event_source: "access-analyzer.amazonaws.com", event_name: "UpdateFindings", request: { status: "ACTIVE" } },
    ] as Partial<EventRecord>[]) {
      expect({ call: over.event_name, verdict: tamper(withCall(over)) }).toEqual({
        call: over.event_name,
        verdict: "rejected:NOT_FOUND",
      });
    }
  });

  it("is confirmed by the same services cut, citing the cut", () => {
    for (const over of [
      { event_source: CONFIG, event_name: "StopConfigurationRecorder" },
      { event_source: "guardduty.amazonaws.com", event_name: "UpdateDetector", request: { enable: false } },
      {
        event_source: "cloudtrail.amazonaws.com",
        event_name: "UpdateTrail",
        request: { enableLogFileValidation: false },
      },
      { event_source: "access-analyzer.amazonaws.com", event_name: "UpdateFindings", request: { status: "ARCHIVED" } },
    ] as Partial<EventRecord>[]) {
      const o = check({ t: "followed_by_tamper", anchor: E.mint.tid, within_minutes: 60 }, withCall(over));
      expect({ call: over.event_name, verdict: verdict(o), refs: refs(o) }).toEqual({
        call: over.event_name,
        verdict: "confirmed",
        refs: [E.mint.tid, E.cut.tid],
      });
    }
  });

  it("confirms a recorder narrowed only where one already recorded, and leaves a narrowed new one open", () => {
    const narrowed = {
      event_source: CONFIG,
      event_name: "PutConfigurationRecorder",
      request: { "recorder.allSupported": false },
    };
    expect(tamper(withCall(narrowed))).toBe("undecidable:FIELD_ABSENT");
    const earlier = ev(
      40,
      {
        time: T(-120),
        event_source: CONFIG,
        event_name: "PutConfigurationRecorder",
        request: { "recorder.allSupported": true },
      },
      { arn_h: U9, handle: "user-9", access_key_h: K_OTHER },
    );
    expect(tamper(withCall(narrowed, [earlier]))).toBe("confirmed");
  });

  it("leaves the claim open on a call that may have cut but whose fields do not say, never confirmed", () => {
    // The resource-type list alone over a known recorder, a detector enabled with data sources the call does not carry,
    // a trail switch turned on beside a log prefix or topic it does not carry, and a finding re-rated to the middle.
    const earlier = ev(
      40,
      {
        time: T(-120),
        event_source: CONFIG,
        event_name: "PutConfigurationRecorder",
        request: { "recorder.allSupported": true },
      },
      { arn_h: U9, handle: "user-9", access_key_h: K_OTHER },
    );
    const open: [Partial<EventRecord>, EventRecord[]][] = [
      [{ event_source: CONFIG, event_name: "PutConfigurationRecorder", request: {} }, [earlier]],
      [
        { event_source: CONFIG, event_name: "PutConfigurationRecorder", request: { "recorder.allSupported": true } },
        [earlier],
      ],
      [{ event_source: "guardduty.amazonaws.com", event_name: "UpdateDetector", request: { enable: true } }, []],
      [
        {
          event_source: "cloudtrail.amazonaws.com",
          event_name: "UpdateTrail",
          request: { enableLogFileValidation: true },
        },
        [],
      ],
      [
        {
          event_source: "securityhub.amazonaws.com",
          event_name: "BatchUpdateFindings",
          request: { "severity.label": "MEDIUM" },
        },
        [],
      ],
    ];
    for (const [over, extra] of open) {
      expect({ call: over.event_name, r: over.request, verdict: tamper(withCall(over, extra)) }).toEqual({
        call: over.event_name,
        r: over.request,
        verdict: "undecidable:FIELD_ABSENT",
      });
    }
  });

  it("cannot check a window that runs past the horizon, or an anchor with no key", () => {
    expect(verdict(check({ t: "followed_by_tamper", anchor: E.used.tid, within_minutes: 1440 }))).toBe(
      "undecidable:OUTSIDE_WINDOW",
    );
    expect(verdict(check({ t: "followed_by_tamper", anchor: E.keyless.tid, within_minutes: 10 }))).toBe(
      "undecidable:FIELD_ABSENT",
    );
  });
});

describe("denied_then_allowed", () => {
  it("confirms a denied then a successful call of the family by the principal, citing both", () => {
    const o = check({ t: "denied_then_allowed", principal: "user-7", family: "identity" });
    expect(verdict(o)).toBe("confirmed");
    expect(refs(o)).toEqual([E.denied.tid, E.attach.tid]);
  });

  it("rejects only when every name of the family drained, and cannot check otherwise", () => {
    expect(verdict(check({ t: "denied_then_allowed", principal: "user-7", family: "key" }))).toBe("rejected:NOT_FOUND");
    // A success before a denial is not the pattern.
    expect(verdict(check({ t: "denied_then_allowed", principal: "user-8", family: "tamper" }))).toBe(
      "rejected:NOT_FOUND",
    );
    expect(verdict(check({ t: "denied_then_allowed", principal: "user-7", family: "exposure" }))).toBe(
      "undecidable:NOT_COVERED",
    );
    // The write sample has no names: it never vouches.
    expect(verdict(check({ t: "denied_then_allowed", principal: "user-7", family: "write_sample" }))).toBe(
      "undecidable:NOT_COVERED",
    );
  });

  it("does not count a throttle as a denial", () => {
    const throttled = { ...E.denied, error_code: "ThrottlingException" } as EventRecord;
    const store = storeWith({ events: EVENTS.map((e) => (e.tid === E.denied.tid ? throttled : e)) });
    expect(verdict(check({ t: "denied_then_allowed", principal: "user-7", family: "identity" }, store))).toBe(
      "rejected:NOT_FOUND",
    );
  });
});

describe("revoked_then_used", () => {
  it("confirms a successful use of the principal's key after its revocation, citing both", () => {
    const o = check({ t: "revoked_then_used", principal: "user-8" });
    expect(verdict(o)).toBe("confirmed");
    expect(refs(o)).toEqual([E.revoke.tid, E.used.tid]);
  });

  it("does not count a refused use or a use after the key was turned back on", () => {
    const active = ev(31, {
      time: T(67),
      event_name: "UpdateAccessKey",
      request: { accessKeyId: K8, status: "Active" },
    });
    const store = storeWith({ events: [...EVENTS, active] });
    // A use after re-activation; the refused one before it never counts. Reads are not vouched, so no rejection.
    expect(verdict(check({ t: "revoked_then_used", principal: "user-8" }, store))).toBe("undecidable:NOT_COVERED");
  });

  it("cannot check a principal with no revocation in the window", () => {
    expect(verdict(check({ t: "revoked_then_used", principal: "user-7" }))).toBe("undecidable:OUTSIDE_WINDOW");
  });
});

describe("every behavior claim", () => {
  it("refuses an extra field and a ref outside the closure", () => {
    expect(verdict(check({ t: "not_deployer", tid: E.mint.tid, x: 1 }))).toBe("rejected:CLAIM_SCHEMA");
    expect(verdict(check({ t: "from_outside", tid: tid(99) }))).toBe("rejected:UNKNOWN_REF");
    expect(verdict(check({ t: "first_use", principal: "user-7", dimension: "network", value: tid(99) }))).toBe(
      "rejected:UNKNOWN_REF",
    );
    expect(verdict(check({ t: "followed_by_tamper", anchor: E.mint.tid, within_minutes: 1441 }))).toBe(
      "rejected:CLAIM_SCHEMA",
    );
  });

  it("returns closed values, valid cites on every confirmation, deterministically, for every type", () => {
    const claims: unknown[] = [
      { t: "first_use", principal: "user-7", dimension: "region", value: "us-west-2" },
      { t: "from_outside", tid: E.stack_write.tid },
      { t: "not_deployer", tid: E.direct.tid },
      { t: "escalates", principal: "user-8", via: E.attach.tid },
      { t: "followed_by_tamper", anchor: E.mint.tid, within_minutes: 60 },
      { t: "denied_then_allowed", principal: "user-7", family: "identity" },
      { t: "revoked_then_used", principal: "user-8" },
      { t: "revoked_then_used", principal: "user-7" },
    ];
    const seen = new Set<string>();
    for (const c of claims) {
      const o = check(c);
      expect(check(c)).toEqual(o);
      expect(CLAIM_STATUSES).toContain(o.status);
      expect(o.defect).toBe(false);
      if (o.status === "confirmed") expect(revalidate(o, STORE)).toEqual({ result: o, defect: false });
      else expect(CHECK_REASONS).toContain(o.reason);
      if (o.type !== undefined) seen.add(o.type);
    }
    expect([...seen].sort()).toEqual([...BEHAVIOUR_CLAIM_TYPES].sort());
    // The lineage claims come after the behaviour claims, the pace and coordination claims after those (their checks:
    // src/intel/check/coord/replicates.test.ts, pace.test.ts).
    expect([
      ...EVENT_CLAIM_TYPES,
      ...BEHAVIOUR_CLAIM_TYPES,
      ...LINEAGE_CLAIM_TYPES,
      ...COORDINATION_CLAIM_TYPES,
    ]).toEqual(CLAIM_TYPES);
  });
});

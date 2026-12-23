import { describe, expect, it } from "vitest";
import { PlannerClaim } from "../../agent/turn.js";
import { ACCOUNT, aggregates, event, RUN_ID } from "../../model/__fixtures__/samples.js";
import {
  EVENT_FAMILIES,
  type EventFamily,
  type EventFamilyCoverage,
  type EventRecord,
  familyOf,
} from "../../model/event.js";
import type { CollectorReceipt } from "../../model/receipt.js";
import { type CheckOutcome, CODE_CLAIM_TYPES, checkClaim, checkCodeClaim } from "../claims.js";
import { buildEvidenceStore, type EvidenceStore, type StoreCoverage } from "../store.js";
import { lineageOf, quietGap } from "./quiet_interval.js";

// The four code-only activity and absence claims. A model can propose none of them. `seen_active`
// confirms from a held successful call in the last two hours and never rejects on an absence; `quiet_interval` confirms
// only from per-key reads in every enabled region, for the whole lineage, over an hour or more ending at the horizon;
// `not_seen` only from every name of the family drained in every enabled region; `no_path` is undecidable until. Proof
// or silence: anything short of that is undecidable.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (c: string): string => c.repeat(32);

const U7 = h("1");
const U8 = h("2");
const U9 = h("3");
const ROLE = h("4");
const K_LONG = h("5"); // user-7's long-term key: the incident's credential
const K_SESS = h("6"); // the session K_LONG started
const K_OTHER = h("7"); // user-8's key
const K_DENIED = h("8");
const OTHER_ACCOUNT = "210987654321";
const HORIZON = "2026-09-08T09:00:00Z";
const at = (hhmm: string): string => `2026-09-08T${hhmm}:00.000Z`;

function ev(n: number, over: Partial<EventRecord>, principal: Partial<EventRecord["principal"]> = {}): EventRecord {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      request: {},
      response_ref: undefined,
      resources: [],
      read_only: true,
      event_name: "GetUser",
      ...over,
      principal: { ...base.principal, arn_h: U7, handle: "user-7", access_key_h: K_LONG, ...principal },
    }),
  ) as EventRecord;
}

const SESSION = { arn_h: U9, handle: "user-9", type: "AssumedRole", access_key_h: K_SESS, session_issuer_h: ROLE };
const E = {
  use: ev(1, { time: at("06:00") }),
  assume: ev(2, {
    time: at("06:10"),
    event_source: "sts.amazonaws.com",
    event_name: "AssumeRole",
    response_ref: { access_key_h: K_SESS },
    resources: [{ type: "AWS::IAM::Role", arn_h: ROLE, handle: "res-3" }],
  }),
  session_use: ev(3, { time: at("06:20") }, SESSION as Partial<EventRecord["principal"]>),
  other_recent: ev(4, { time: at("07:30") }, { arn_h: U8, handle: "user-8", access_key_h: K_OTHER }),
  denied_recent: ev(5, { time: at("08:30"), error_code: "AccessDenied" }, { access_key_h: K_DENIED }),
  other_old: ev(7, { time: at("06:40") }, { arn_h: U8, handle: "user-8", access_key_h: K_OTHER }),
  key_write: ev(6, { time: at("06:30"), event_name: "CreateAccessKey", read_only: false }),
};
const EVENTS = Object.values(E);

function eventsReceipt(region: string, over: Partial<CollectorReceipt> = {}): CollectorReceipt {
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
    ...over,
  } as CollectorReceipt;
}

function looked(families: EventFamily[] = ["identity", "key"]): EventFamilyCoverage[] {
  return families.map((family) => ({
    family,
    status: "OK",
    names: EVENT_FAMILIES[family].map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
  }));
}

type Activity = NonNullable<StoreCoverage["activity"]>;
const streamed = (region: string, read_from = at("05:00")): Activity[number] => ({
  account: ACCOUNT,
  region,
  read_from,
  read_events: true,
  swept_keys_h: [],
});
const swept = (region: string, keys: string[]): Activity[number] => ({
  account: ACCOUNT,
  region,
  read_from: at("05:00"),
  read_events: false,
  swept_keys_h: keys,
});

function storeWith(o: {
  regions?: string[];
  receipts?: CollectorReceipt[];
  families?: EventFamilyCoverage[];
  activity?: Activity;
  events?: EventRecord[];
}): EvidenceStore {
  const regions = o.regions ?? ["us-east-1"];
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-08T09:10:00Z",
    horizon: HORIZON,
    evidence: [],
    events: o.events ?? EVENTS,
    findings: [],
    history: { baseline: [], resolved: [] },
    aggregates: aggregates(),
    coverage: {
      receipts: o.receipts ?? regions.map((r) => eventsReceipt(r)),
      controls: [],
      regions_by_account: { [ACCOUNT]: regions },
      clusters: [],
      event_families: regions.map((region) => ({ account: ACCOUNT, region, families: o.families ?? looked() })),
      ...(o.activity === undefined ? {} : { activity: o.activity }),
    },
  });
}

const CLOSURE = ["user-7", "user-8", "res-3", "res-4", "cred-1", ...EVENTS.map((e) => e.tid)];
const run = (claim: unknown, store: EvidenceStore): CheckOutcome => checkCodeClaim(claim, { closure: CLOSURE }, store);
const verdict = (o: CheckOutcome): string => (o.reason === undefined ? o.status : `${o.status}:${o.reason}`);

const quiet = (from: string, subject: string = E.use.tid, to = HORIZON) => ({ t: "quiet_interval", subject, from, to });

describe("code-only claims", () => {
  it("are not proposable: the planner's schema and the proposal checker refuse every one", () => {
    const store = storeWith({});
    const claims = [
      { t: "seen_active", subject: E.use.tid },
      quiet(at("07:00")),
      { t: "not_seen", actor: "user-8", family: "identity", scope: ACCOUNT },
      { t: "no_path", from: "user-7", jewel: "res-3" },
    ];
    expect(claims.map((c) => c.t)).toEqual([...CODE_CLAIM_TYPES]);
    for (const c of claims) {
      expect(PlannerClaim.safeParse(c).success, c.t).toBe(false);
      expect(verdict(checkClaim(c, { closure: CLOSURE }, store)), c.t).toBe("rejected:CLAIM_SCHEMA");
    }
  });

  it("refuse a subject outside the case closure, and a principal as an activity subject", () => {
    const store = storeWith({});
    expect(verdict(run({ t: "seen_active", subject: tid(99) }, store))).toBe("rejected:UNKNOWN_REF");
    expect(verdict(run({ t: "seen_active", subject: "user-7" }, store))).toBe("rejected:CLAIM_SCHEMA");
    expect(verdict(run({ t: "seen_active", subject: "res-3" }, store))).toBe("rejected:CLAIM_SCHEMA");
  });
});

describe("seen_active", () => {
  const store = storeWith({});

  it("confirms from a successful call by the key in the last two hours, citing it", () => {
    const o = run({ t: "seen_active", subject: E.other_recent.tid }, store);
    expect(verdict(o)).toBe("confirmed");
    expect(o.defect).toBe(false);
    expect(o.cites.map((c) => c.ref)).toEqual([E.other_recent.tid]);
  });

  it("never rejects: a key not seen recently, or seen only refused, is undecidable", () => {
    expect(verdict(run({ t: "seen_active", subject: E.use.tid }, store))).toBe("undecidable:NOT_COVERED");
    expect(verdict(run({ t: "seen_active", subject: E.denied_recent.tid }, store))).toBe("undecidable:NOT_COVERED");
  });

  it("a credential handle the store cannot resolve is undecidable", () => {
    expect(verdict(run({ t: "seen_active", subject: "cred-1" }, store))).toBe("undecidable:REF_UNRESOLVED");
  });
});

describe("quiet_interval", () => {
  it("the lineage is the key and what it minted", () => {
    const store = storeWith({});
    expect(lineageOf(K_LONG, false, store).map((k) => [k.key, k.session, k.depth])).toEqual([
      [K_LONG, false, 0],
      [K_SESS, true, 1],
    ]);
  });

  it("confirms when a stream read every call of every key in every enabled region, over an hour ending at the horizon", () => {
    const store = storeWith({
      regions: ["us-east-1", "eu-west-1"],
      activity: [streamed("us-east-1"), streamed("eu-west-1")],
    });
    const o = run(quiet(at("07:00")), store);
    expect(verdict(o)).toBe("confirmed");
    expect(o.defect).toBe(false);
  });

  it("a call by the key or by a session it started inside the interval contradicts it", () => {
    const store = storeWith({ activity: [streamed("us-east-1")] });
    expect(verdict(run(quiet(at("05:30")), store))).toBe("rejected:MISMATCH");
    const o = run(quiet(at("06:15")), store);
    expect(verdict(o)).toBe("rejected:MISMATCH");
    expect(o.cites.map((c) => c.ref)).toEqual([E.key_write.tid]);
    // Only the session's call inside: the descendant contradicts it.
    const sessionOnly = storeWith({ activity: [streamed("us-east-1")], events: [E.use, E.assume, E.session_use] });
    const d = run(quiet(at("06:15")), sessionOnly);
    expect(verdict(d)).toBe("rejected:MISMATCH");
    expect(d.cites.map((c) => c.ref)).toEqual([E.session_use.tid]);
  });

  it("the key sweep vouches for the long-term key only: a session it started leaves the interval unchecked", () => {
    const store = storeWith({ activity: [swept("us-east-1", [K_LONG])] });
    expect(verdict(run(quiet(at("07:00")), store))).toBe("undecidable:NOT_COVERED");
    const gap = quietGap(lineageOf(K_LONG, false, store), Date.parse(at("07:00")), store);
    expect(gap).toEqual({
      regions: [{ account: ACCOUNT, region: "us-east-1" }],
      descendants_unread: 1,
      subject_unread: false,
    });
    // A key the sweep left out is unchecked too.
    const leftOut = storeWith({ activity: [swept("us-east-1", [K_LONG])], events: [E.use, E.other_old] });
    expect(verdict(run(quiet(at("07:00"), E.other_old.tid), leftOut))).toBe("undecidable:NOT_COVERED");
    // The same key swept, with nothing it minted: confirmed.
    const covered = storeWith({ activity: [swept("us-east-1", [K_OTHER])], events: [E.use, E.other_old] });
    expect(verdict(run(quiet(at("07:00"), E.other_old.tid), covered))).toBe("confirmed");
  });

  it("an enabled region without a read, or a read that began after the interval, leaves it unchecked", () => {
    const twoRegions = storeWith({ regions: ["us-east-1", "eu-west-1"], activity: [streamed("us-east-1")] });
    expect(verdict(run(quiet(at("07:00")), twoRegions))).toBe("undecidable:NOT_COVERED");
    expect(quietGap(lineageOf(K_LONG, false, twoRegions), Date.parse(at("07:00")), twoRegions).regions).toEqual([
      { account: ACCOUNT, region: "eu-west-1" },
    ]);
    const late = storeWith({ activity: [streamed("us-east-1", at("07:30"))] });
    expect(verdict(run(quiet(at("07:00")), late))).toBe("undecidable:NOT_COVERED");
    expect(verdict(run(quiet(at("07:00")), storeWith({})))).toBe("undecidable:NOT_COVERED");
  });

  it("an interval shorter than an hour, or not ending at the horizon, is never checked", () => {
    const store = storeWith({ activity: [streamed("us-east-1")] });
    expect(verdict(run(quiet(at("08:30")), store))).toBe("undecidable:OUTSIDE_WINDOW");
    expect(verdict(run(quiet(at("06:45"), E.use.tid, at("08:45")), store))).toBe("undecidable:OUTSIDE_WINDOW");
  });
});

describe("not_seen", () => {
  const claim = { t: "not_seen", actor: "user-8", family: "identity", scope: ACCOUNT };

  it("confirms when every name of the family drained in every enabled region and the actor made none", () => {
    expect(familyOf("iam.amazonaws.com", "GetUser")).toBeUndefined();
    const o = run(claim, storeWith({}));
    expect(verdict(o)).toBe("confirmed");
    expect(o.defect).toBe(false);
  });

  it("an event of the family by the actor contradicts it", () => {
    expect(familyOf("iam.amazonaws.com", "CreateAccessKey")).toBe("key");
    const o = run({ ...claim, actor: "user-7", family: "key" }, storeWith({}));
    expect(verdict(o)).toBe("rejected:MISMATCH");
    expect(o.cites.map((c) => c.ref)).toEqual([E.key_write.tid]);
  });

  it("a family not looked up, or read by no name, is undecidable", () => {
    expect(verdict(run(claim, storeWith({ families: looked(["key"]) })))).toBe("undecidable:NOT_COVERED");
    expect(verdict(run({ ...claim, family: "write_sample" }, storeWith({})))).toBe("undecidable:NOT_COVERED");
  });

  it("a partial read, a name not drained, a region with no read or another account is undecidable", () => {
    const partial = storeWith({ receipts: [eventsReceipt("us-east-1", { status: "PARTIAL", reason: "Throttled" })] });
    expect(verdict(run(claim, partial))).toBe("undecidable:NOT_COVERED");
    const names = EVENT_FAMILIES.identity.map((name, i) =>
      i > 0
        ? { name, pages: 1, rows: 0, exhausted: true }
        : { name, pages: 1, rows: 0, exhausted: false, stop: "Throttled" },
    );
    const undrained = storeWith({
      families: [{ family: "identity", status: "PARTIAL", reason: "Throttled", names } as EventFamilyCoverage],
    });
    expect(verdict(run(claim, undrained))).toBe("undecidable:NOT_COVERED");
    const noRead = storeWith({ regions: ["us-east-1", "eu-west-1"], receipts: [eventsReceipt("us-east-1")] });
    expect(verdict(run(claim, noRead))).toBe("undecidable:NOT_COVERED");
    expect(verdict(run({ ...claim, scope: OTHER_ACCOUNT }, storeWith({})))).toBe("undecidable:NOT_COVERED");
  });

  it("an actor with nothing held to cite stays undecidable", () => {
    const store = storeWith({ events: [E.use, E.key_write] });
    expect(verdict(run(claim, store))).toBe("undecidable:REF_UNRESOLVED");
  });
});

describe("no_path", () => {
  it("is undecidable when activity comparison data is absent, after its references resolve", () => {
    const store = storeWith({});
    expect(verdict(run({ t: "no_path", from: "user-7", jewel: "res-3" }, store))).toBe("undecidable:NOT_COVERED");
    expect(verdict(run({ t: "no_path", from: E.use.tid, jewel: "res-3" }, store))).toBe("undecidable:NOT_COVERED");
    expect(verdict(run({ t: "no_path", from: "user-7", jewel: "res-4" }, store))).toBe("undecidable:REF_UNRESOLVED");
  });
});

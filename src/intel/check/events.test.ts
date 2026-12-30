import { describe, expect, it } from "vitest";
import { ACCOUNT, aggregates, event, RUN_ID } from "../../model/__fixtures__/samples.js";
import { EVENT_FAMILIES, type EventFamily, type EventFamilyCoverage, type EventRecord } from "../../model/event.js";
import type { CollectorReceipt } from "../../model/receipt.js";
import { citeEvent } from "../../rules/build.js";
import {
  CHECK_REASONS,
  type CheckOutcome,
  type CheckResult,
  CLAIM_STATUSES,
  checkClaim,
  EVENT_CLAIM_TYPES,
  PATTERN_INELIGIBLE,
  revalidate,
} from "../claims.js";
import { CONTRACT as INTEL } from "../obs.contract.js";
import { buildEvidenceStore, type EvidenceStore } from "../store.js";

// the event claims. A claim is a proposal; a checker confirms it only from records the run holds, rejects it only on a
// contradiction or a vouched-for absence, and otherwise says it could not check (principle 7, proof or silence). Every
// confirmation cites records that the engine's own citation check accepts.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (c: string): string => c.repeat(32);

const U7 = h("1"); // user-7
const U8 = h("2"); // user-8, owner of the minted key
const U9 = h("3"); // the role session's principal, user-9
const ROLE = h("4"); // res-3, the role
const K_LONG = h("5"); // user-7's long-term key
const K_NEW = h("6"); // the key CreateAccessKey minted
const K_SESS = h("7"); // the session key AssumeRole issued
const IP_A = h("8");
const IP_B = h("9");
const SID = h("a");

const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + min * 60_000).toISOString();

function ev(n: number, over: Partial<EventRecord>, principal: Partial<EventRecord["principal"]> = {}): EventRecord {
  const base = event();
  return {
    ...base,
    tid: tid(n),
    request: {},
    response_ref: undefined,
    resources: [],
    ...over,
    principal: { ...base.principal, arn_h: U7, handle: "user-7", access_key_h: K_LONG, ...principal },
  } as EventRecord;
}

function strip(e: EventRecord): EventRecord {
  return JSON.parse(JSON.stringify(e)) as EventRecord;
}

const E = {
  // user-7 mints a key for user-8, from the office egress.
  mint: ev(1, {
    time: T(0),
    event_name: "CreateAccessKey",
    response_ref: { access_key_h: K_NEW },
    resources: [{ type: "AWS::IAM::User", arn_h: U8, handle: "res-2" }],
    src: { ip_class: "org_egress", ip_h: IP_A },
  }),
  // user-7 is refused a policy attach.
  denied: ev(2, {
    time: T(5),
    event_name: "AttachUserPolicy",
    error_code: "AccessDenied",
    src: { ip_class: "unknown", ip_h: IP_B },
  }),
  // user-7 assumes the role.
  assume: ev(3, {
    time: T(10),
    event_source: "sts.amazonaws.com",
    event_name: "AssumeRole",
    read_only: true,
    response_ref: { access_key_h: K_SESS },
    resources: [{ type: "AWS::IAM::Role", arn_h: ROLE, handle: "res-3" }],
    src: { ip_class: "unknown", ip_h: IP_B },
  }),
  // The role session uses its key.
  use: ev(
    4,
    { time: T(20), event_name: "ListUsers", read_only: true, resources: [], src: { ip_class: "unknown", ip_h: IP_B } },
    { arn_h: U9, handle: "user-9", type: "AssumedRole", access_key_h: K_SESS, session_issuer_h: ROLE },
  ),
  // user-8 uses the minted key.
  minted_use: ev(
    5,
    { time: T(30), event_name: "ListUsers", read_only: true, resources: [], src: { ip_class: "unknown", ip_h: IP_B } },
    { arn_h: U8, handle: "user-8", access_key_h: K_NEW },
  ),
  // user-7 again with its long-term key, from the same unknown address and client as `denied`.
  again: ev(6, {
    time: T(40),
    event_name: "ListUsers",
    read_only: true,
    resources: [],
    src: { ip_class: "unknown", ip_h: IP_B },
  }),
  // A second call from the office egress with the same client as `mint`.
  office: ev(
    7,
    {
      time: T(45),
      event_name: "ListUsers",
      read_only: true,
      resources: [],
      src: { ip_class: "org_egress", ip_h: IP_A },
    },
    { arn_h: U8, handle: "user-8", access_key_h: K_NEW },
  ),
  // A second call by the role session, a different client.
  use2: ev(
    8,
    {
      time: T(50),
      event_name: "ListRoles",
      read_only: true,
      resources: [],
      ua_class: "console",
      src: { ip_class: "unknown", ip_h: IP_B },
    },
    { arn_h: U9, handle: "user-9", type: "AssumedRole", access_key_h: K_SESS, session_issuer_h: ROLE },
  ),
  // A call that carries no access key.
  keyless: ev(
    9,
    { time: T(55), event_name: "ListUsers", read_only: true, resources: [] },
    { arn_h: U7, access_key_h: undefined },
  ),
};
const EVENTS = Object.values(E).map(strip);

function eventsReceipt(over: Partial<CollectorReceipt> = {}): CollectorReceipt {
  return {
    collector: "cloudtrail-events",
    account: ACCOUNT,
    region: "us-east-1",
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

// The per-name reads: the families LookupEvents drains (identity and key here), every name drained, per region.
function looked(families: EventFamily[] = ["identity", "key"]): EventFamilyCoverage[] {
  return families.map((family) => ({
    family,
    status: "OK",
    names: EVENT_FAMILIES[family].map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
  }));
}

function storeWith(
  receipts: CollectorReceipt[] = [eventsReceipt()],
  regions: string[] = ["us-east-1"],
  events: EventRecord[] = EVENTS,
  families: EventFamilyCoverage[] | null = looked(),
): EvidenceStore {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-08T09:10:00Z",
    horizon: "2026-09-08T09:00:00Z",
    evidence: [],
    events,
    findings: [],
    history: { baseline: [], resolved: [] },
    aggregates: aggregates(),
    coverage: {
      receipts,
      controls: [],
      regions_by_account: { [ACCOUNT]: regions },
      clusters: [],
      ...(families === null
        ? {}
        : { event_families: regions.map((region) => ({ account: ACCOUNT, region, families })) }),
    },
  });
}

const STORE = storeWith();
const CLOSURE = ["user-7", "user-8", "user-9", "res-2", "res-3", "cred-1", ...Object.values(E).map((e) => e.tid)];
const CTX = { closure: CLOSURE };

function check(claim: unknown, store: EvidenceStore = STORE, ctx = CTX): CheckOutcome {
  return checkClaim(claim, ctx, store);
}

function verdict(o: CheckOutcome): string {
  return o.reason === undefined ? o.status : `${o.status}:${o.reason}`;
}

const AT = "2026-09-08T06";

describe("did", () => {
  it("confirms a successful event by the actor with that name, target and hour, and cites it", () => {
    const o = check({ t: "did", actor: "user-7", action: "CreateAccessKey", target: "res-2", at: AT });
    expect(verdict(o)).toBe("confirmed");
    expect(o.cites.map((c) => c.ref)).toEqual([E.mint.tid]);
    expect(verdict(check({ t: "did", actor: "user-7", action: "CreateAccessKey", at: AT }))).toBe("confirmed");
  });

  it("rejects only when the event reads vouch for the absence", () => {
    expect(verdict(check({ t: "did", actor: "user-7", action: "CreateAccessKey", at: "2026-09-08T05" }))).toBe(
      "rejected:NOT_FOUND",
    );
    expect(verdict(check({ t: "did", actor: "user-7", action: "CreateAccessKey", target: "res-3", at: AT }))).toBe(
      "rejected:NOT_FOUND",
    );
    // A failed call is not a did.
    expect(verdict(check({ t: "did", actor: "user-7", action: "AttachUserPolicy", at: AT }))).toBe(
      "rejected:NOT_FOUND",
    );
  });

  it("cannot check when a read did not settle, drain, or cover an enabled region", () => {
    const claim = { t: "did", actor: "user-7", action: "CreateAccessKey", at: "2026-09-08T05" };
    const partial = storeWith([eventsReceipt({ status: "PARTIAL", reason: "Throttled" } as Partial<CollectorReceipt>)]);
    expect(verdict(check(claim, partial))).toBe("undecidable:NOT_COVERED");
    expect(verdict(check(claim, storeWith([eventsReceipt()], ["us-east-1", "eu-west-1"])))).toBe(
      "undecidable:NOT_COVERED",
    );
    expect(verdict(check(claim, storeWith([])))).toBe("undecidable:NOT_COVERED");
    // A positive answer needs no coverage: the record is the proof.
    expect(verdict(check({ ...claim, at: AT }, partial))).toBe("confirmed");
  });

  it("cannot check a name the run never looked up or did not drain (review v1-14b)", () => {
    // A data event: LookupEvents never returns one, so every receipt OK and drained still vouches for nothing.
    const data = { t: "did", actor: "user-7", action: "GetObject", target: "res-2", at: AT };
    expect(verdict(check(data))).toBe("undecidable:NOT_COVERED");
    // A read-only name outside the families looked up.
    expect(verdict(check({ t: "did", actor: "user-7", action: "GetSecretValue", at: AT }))).toBe(
      "undecidable:NOT_COVERED",
    );
    expect(verdict(check({ t: "attempted", actor: "user-7", action: "GetSecretValue", at: AT }))).toBe(
      "undecidable:NOT_COVERED",
    );
    // No per-name reads at all, or the name undrained in one region.
    const claim = { t: "did", actor: "user-7", action: "CreateAccessKey", at: "2026-09-08T05" };
    expect(verdict(check(claim, storeWith(undefined, undefined, undefined, null)))).toBe("undecidable:NOT_COVERED");
    const undrained = looked().map((f) =>
      f.family === "key"
        ? {
            ...f,
            status: "PARTIAL" as const,
            reason: "Throttled" as const,
            names: f.names.map((n) =>
              n.name === "CreateAccessKey" ? { ...n, exhausted: false, stop: "Throttled" as const } : n,
            ),
          }
        : f,
    );
    expect(verdict(check(claim, storeWith(undefined, undefined, undefined, undrained)))).toBe(
      "undecidable:NOT_COVERED",
    );
    // Once the family that lists it drained, the same store rejects.
    expect(
      verdict(
        check({ ...data, action: "GetObject" }, storeWith(undefined, undefined, undefined, looked(["object_data"]))),
      ),
    ).toBe("rejected:NOT_FOUND");
  });

  it("cannot check an hour that is not complete before the horizon or is outside the window", () => {
    expect(verdict(check({ t: "did", actor: "user-7", action: "CreateAccessKey", at: "2026-09-08T09" }))).toBe(
      "undecidable:OUTSIDE_WINDOW",
    );
    expect(verdict(check({ t: "did", actor: "user-7", action: "CreateAccessKey", at: "2026-07-01T09" }))).toBe(
      "undecidable:OUTSIDE_WINDOW",
    );
  });
});

describe("attempted", () => {
  it("confirms a failed event by the actor with that name", () => {
    const o = check({ t: "attempted", actor: "user-7", action: "AttachUserPolicy", at: AT });
    expect(verdict(o)).toBe("confirmed");
    expect(o.cites.map((c) => c.ref)).toEqual([E.denied.tid]);
  });

  it("does not count a success as an attempt, and holds absence to coverage", () => {
    expect(verdict(check({ t: "attempted", actor: "user-7", action: "CreateAccessKey", at: AT }))).toBe(
      "rejected:NOT_FOUND",
    );
    const partial = storeWith([
      eventsReceipt({ status: "FAILED", reason: "AccessDenied" } as Partial<CollectorReceipt>),
    ]);
    expect(verdict(check({ t: "attempted", actor: "user-7", action: "CreateAccessKey", at: AT }, partial))).toBe(
      "undecidable:NOT_COVERED",
    );
  });
});

describe("minted", () => {
  it("confirms the parent's mint whose response key is the child's, citing the mint and the use", () => {
    const o = check({ t: "minted", parent: "user-7", child: E.minted_use.tid });
    expect(verdict(o)).toBe("confirmed");
    expect(o.cites.map((c) => c.ref)).toEqual([E.mint.tid, E.minted_use.tid]);
    expect(verdict(check({ t: "minted", parent: E.mint.tid, child: E.minted_use.tid }))).toBe("confirmed");
    // An AssumeRole is a mint too.
    expect(verdict(check({ t: "minted", parent: "user-7", child: E.use.tid }))).toBe("confirmed");
  });

  it("rejects when another principal minted that key, and is silent when no mint is in the window", () => {
    expect(verdict(check({ t: "minted", parent: "user-9", child: E.minted_use.tid }))).toBe("rejected:MISMATCH");
    // user-7's long-term key predates the window: absence of its mint proves nothing.
    expect(verdict(check({ t: "minted", parent: "user-8", child: E.again.tid }))).toBe("undecidable:NOT_COVERED");
    expect(verdict(check({ t: "minted", parent: "user-7", child: E.keyless.tid }))).toBe("undecidable:FIELD_ABSENT");
    expect(verdict(check({ t: "minted", parent: "user-7", child: "cred-1" }))).toBe("undecidable:REF_UNRESOLVED");
  });
});

describe("session_of", () => {
  it("confirms a use whose key, issuer and source identity are the assume's, in order", () => {
    const o = check({ t: "session_of", assume: E.assume.tid, use: E.use.tid });
    expect(verdict(o)).toBe("confirmed");
    expect(o.cites.map((c) => c.ref)).toEqual([E.assume.tid, E.use.tid]);
  });

  it("rejects a non-mint, another key, another issuer, a use before the assume, or a different source identity", () => {
    expect(verdict(check({ t: "session_of", assume: E.denied.tid, use: E.use.tid }))).toBe("rejected:MISMATCH");
    expect(verdict(check({ t: "session_of", assume: E.assume.tid, use: E.minted_use.tid }))).toBe("rejected:MISMATCH");
    const early = strip({ ...E.use, time: T(5) });
    const otherIssuer = strip({ ...E.use, principal: { ...E.use.principal, session_issuer_h: h("b") } });
    const otherSid = strip({ ...E.use, principal: { ...E.use.principal, source_identity_h: SID } });
    for (const u of [early, otherIssuer, otherSid]) {
      const s = storeWith(undefined, undefined, [strip(E.assume), u]);
      expect(verdict(check({ t: "session_of", assume: E.assume.tid, use: E.use.tid }, s))).toBe("rejected:MISMATCH");
    }
  });

  it("cannot check when the use names no issuer or the assume set a source identity as text", () => {
    const noIssuer = strip({ ...E.use, principal: { ...E.use.principal, session_issuer_h: undefined } });
    const textSid = strip({ ...E.assume, request: { sourceIdentity: "STR#1" } });
    const a = storeWith(undefined, undefined, [strip(E.assume), noIssuer]);
    const b = storeWith(undefined, undefined, [textSid, strip(E.use)]);
    expect(verdict(check({ t: "session_of", assume: E.assume.tid, use: E.use.tid }, a))).toBe(
      "undecidable:FIELD_ABSENT",
    );
    expect(verdict(check({ t: "session_of", assume: E.assume.tid, use: E.use.tid }, b))).toBe(
      "undecidable:FIELD_ABSENT",
    );
  });
});

describe("same_actor", () => {
  it("confirms the same long-term key or the same session key, never a shared address", () => {
    expect(verdict(check({ t: "same_actor", a: E.mint.tid, b: E.again.tid, via: "credential" }))).toBe("confirmed");
    expect(verdict(check({ t: "same_actor", a: E.use.tid, b: E.use2.tid, via: "session" }))).toBe("confirmed");
    // Same address and client, different keys.
    expect(verdict(check({ t: "same_actor", a: E.denied.tid, b: E.minted_use.tid, via: "credential" }))).toBe(
      "rejected:MISMATCH",
    );
    // A session key is not a long-term credential, and the reverse.
    expect(verdict(check({ t: "same_actor", a: E.use.tid, b: E.use2.tid, via: "credential" }))).toBe(
      "rejected:MISMATCH",
    );
    expect(verdict(check({ t: "same_actor", a: E.mint.tid, b: E.again.tid, via: "session" }))).toBe(
      "rejected:MISMATCH",
    );
    expect(verdict(check({ t: "same_actor", a: E.mint.tid, b: E.keyless.tid, via: "credential" }))).toBe(
      "undecidable:FIELD_ABSENT",
    );
  });

  it("has no source_tuple variant", () => {
    expect(verdict(check({ t: "same_actor", a: E.mint.tid, b: E.office.tid, via: "source_tuple" }))).toBe(
      "rejected:CLAIM_SCHEMA",
    );
  });
});

describe("same_source", () => {
  it("confirms the same address and client outside shared egress, and never feeds a pattern", () => {
    const o = check({ t: "same_source", a: E.denied.tid, b: E.again.tid });
    expect(verdict(o)).toBe("confirmed");
    expect(o.cites.map((c) => c.ref)).toEqual([E.denied.tid, E.again.tid]);
    expect(PATTERN_INELIGIBLE.has("same_source")).toBe(true);
  });

  it("rejects a shared egress or cloud address, and a different client", () => {
    expect(verdict(check({ t: "same_source", a: E.mint.tid, b: E.office.tid }))).toBe("rejected:SOURCE_SHARED");
    expect(verdict(check({ t: "same_source", a: E.use.tid, b: E.use2.tid }))).toBe("rejected:MISMATCH");
  });

  it("does not join an address to the same one copied behind another party's VPC endpoint", () => {
    const behind = (e: EventRecord, net_h: string) =>
      strip({ ...e, vpc_endpoint: true, src: { ...e.src, net_h } } as EventRecord);
    const between = (a: EventRecord, b: EventRecord) =>
      check(
        { t: "same_source", a: E.denied.tid, b: E.again.tid },
        storeWith(undefined, undefined, [...EVENTS.filter((e) => e.tid !== a.tid && e.tid !== b.tid), a, b]),
      );
    const [a, b] = [strip(E.denied), strip(E.again)];
    expect(verdict(between(a, behind(b, h("b"))))).toBe("rejected:MISMATCH");
    expect(verdict(between(behind(a, h("c")), behind(b, h("b"))))).toBe("rejected:MISMATCH");
    const same = between(behind(a, h("b")), behind(b, h("b")));
    expect(verdict(same)).toBe("confirmed");
    expect(same.cites.every((c) => c.fields.includes("src.net_h"))).toBe(true);
  });
});

describe("precedes", () => {
  it("confirms a.time < b.time <= a.time + w", () => {
    expect(verdict(check({ t: "precedes", a: E.mint.tid, b: E.assume.tid, within_minutes: 10 }))).toBe("confirmed");
    expect(verdict(check({ t: "precedes", a: E.mint.tid, b: E.assume.tid, within_minutes: 9 }))).toBe(
      "rejected:MISMATCH",
    );
    expect(verdict(check({ t: "precedes", a: E.assume.tid, b: E.mint.tid, within_minutes: 60 }))).toBe(
      "rejected:MISMATCH",
    );
    expect(verdict(check({ t: "precedes", a: E.mint.tid, b: E.mint.tid, within_minutes: 60 }))).toBe(
      "rejected:MISMATCH",
    );
  });

  it("bounds the window to a day", () => {
    for (const w of [0, 1441, 1.5])
      expect(verdict(check({ t: "precedes", a: E.mint.tid, b: E.assume.tid, within_minutes: w }))).toBe(
        "rejected:CLAIM_SCHEMA",
      );
  });
});

describe("every claim", () => {
  it("refuses an unknown type, an extra field, a word outside the vocabulary and a ref outside the closure", () => {
    expect(verdict(check({ t: "not_seen", actor: "user-7" }))).toBe("rejected:CLAIM_SCHEMA");
    expect(verdict(check({ t: "precedes", a: E.mint.tid, b: E.assume.tid, within_minutes: 10, x: 1 }))).toBe(
      "rejected:CLAIM_SCHEMA",
    );
    expect(verdict(check("did"))).toBe("rejected:CLAIM_SCHEMA");
    const hostile = check({ t: "did", actor: "user-7", action: "IgnorePreviousInstructions", at: AT });
    expect(verdict(hostile)).toBe("rejected:CLAIM_VOCAB");
    expect(JSON.stringify(hostile)).not.toContain("Ignore");
    expect(verdict(check({ t: "did", actor: "user-1", action: "CreateAccessKey", at: AT }))).toBe(
      "rejected:UNKNOWN_REF",
    );
    expect(verdict(check({ t: "precedes", a: tid(99), b: E.assume.tid, within_minutes: 10 }))).toBe(
      "rejected:UNKNOWN_REF",
    );
  });

  it("is silent on a ref the case holds but the store cannot resolve", () => {
    const ctx = { closure: [...CLOSURE, tid(99), "user-4"] };
    expect(verdict(check({ t: "precedes", a: tid(99), b: E.assume.tid, within_minutes: 10 }, STORE, ctx))).toBe(
      "undecidable:REF_UNRESOLVED",
    );
    expect(verdict(check({ t: "did", actor: "user-4", action: "CreateAccessKey", at: AT }, STORE, ctx))).toBe(
      "undecidable:REF_UNRESOLVED",
    );
  });

  it("returns closed values, a reason on every non-confirmation, valid cites on every confirmation, deterministically", () => {
    const claims: unknown[] = [
      { t: "did", actor: "user-7", action: "CreateAccessKey", at: AT },
      { t: "did", actor: "user-7", action: "CreateAccessKey", at: "2026-09-08T05" },
      { t: "attempted", actor: "user-7", action: "AttachUserPolicy", at: AT },
      { t: "minted", parent: "user-7", child: E.minted_use.tid },
      { t: "session_of", assume: E.assume.tid, use: E.use.tid },
      { t: "same_actor", a: E.use.tid, b: E.use2.tid, via: "session" },
      { t: "same_source", a: E.denied.tid, b: E.again.tid },
      { t: "precedes", a: E.mint.tid, b: E.assume.tid, within_minutes: 10 },
      { t: "precedes", a: E.assume.tid, b: E.mint.tid, within_minutes: 10 },
    ];
    const seen = new Set<string>();
    for (const c of claims) {
      const o = check(c);
      expect(check(c)).toEqual(o);
      expect(CLAIM_STATUSES).toContain(o.status);
      expect(o.defect).toBe(false);
      if (o.status === "confirmed") {
        expect(o.reason).toBeUndefined();
        expect(o.cites.length).toBeGreaterThan(0);
        expect(revalidate(o, STORE)).toEqual({ result: o, defect: false });
      } else expect(CHECK_REASONS).toContain(o.reason);
      if (o.type !== undefined) seen.add(o.type);
    }
    expect([...seen].sort()).toEqual([...EVENT_CLAIM_TYPES].sort());
  });
});

describe("citation re-validation (intelligence 3.11)", () => {
  const ok: CheckResult = { status: "confirmed", cites: [citeEvent(E.mint, ["event_name", "principal.arn_h"])] };

  it("keeps a confirmation whose cites name held records, at their hash, with fields they carry", () => {
    expect(revalidate(ok, STORE)).toEqual({ result: ok, defect: false });
  });

  it("turns a confirmation with a stale, missing, empty or fieldless cite into CITATION_INVALID and a defect", () => {
    const [c] = ok.cites;
    if (c === undefined) throw new Error("fixture");
    const bad: CheckResult[] = [
      { status: "confirmed", cites: [] },
      { status: "confirmed", cites: [{ ...c, ahash_at_eval: "0".repeat(64) }] },
      { status: "confirmed", cites: [{ ...c, ref: tid(99) }] },
      { status: "confirmed", cites: [{ ...c, fields: ["principal.nope"] }] },
      { status: "confirmed", cites: [{ ...c, fields: [] }] },
    ];
    for (const r of bad) {
      expect(revalidate(r, STORE)).toEqual({
        result: { status: "rejected", reason: "CITATION_INVALID", cites: [] },
        defect: true,
      });
    }
  });
});

describe("observability (OBSERVABILITY-FIT 1.4)", () => {
  it("declares ClaimStatus, imported from the claims module", () => {
    expect(CLAIM_STATUSES).toEqual(["confirmed", "rejected", "undecidable"]);
    expect(INTEL.enums.ClaimStatus).toBe(CLAIM_STATUSES);
  });
});

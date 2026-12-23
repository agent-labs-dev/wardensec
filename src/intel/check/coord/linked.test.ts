import { describe, expect, it } from "vitest";
import { PlannerClaim } from "../../../agent/turn.js";
import { ACCOUNT, aggregates, event, RUN_ID } from "../../../model/__fixtures__/samples.js";
import type { EventConn, EventPrincipal, EventRecord, EventSrc } from "../../../model/event.js";
import { buildCase, type CaseDecided, type CaseStatement } from "../../casefile.js";
import type { CaseSeed } from "../../cases.js";
import { type CheckOutcome, checkClaim } from "../../claims.js";
import { buildEvidenceStore, type EvidenceStore } from "../../store.js";
import { swarmOf } from "../../swarm.js";
import { SHARED_PROVIDER_ASNS } from "./same_origin_asn.js";

// the linked-only coordination claims. same_tooling needs a complete AWS-recorded fingerprint and an
// equal call-sequence signature, never the user agent; overlapping_sessions needs overlapping windows from one /24 or
// AS outside the estate's egress; same_origin_asn needs one AS that is not AWS's, the estate's or a shared provider's.
// What they confirm joins an actor only as `linked`: never lineage, never counted toward a swarm, never a swarm alone.

const START = Date.parse("2026-09-08T06:00:00Z");
const hex = (i: number): string => i.toString(16).padStart(32, "0");
let n = 0;
const tid = (): `t/${string}` => `t/00000000-0000-4000-8000-${(++n).toString(16).padStart(12, "0")}`;

const A = { arn_h: hex(1), access_key_h: hex(2), handle: "user-1" };
const B = { arn_h: hex(11), access_key_h: hex(12), handle: "user-2" };
const C = { arn_h: hex(21), access_key_h: hex(22), handle: "user-3" };
const CONN: EventConn = {
  tls: "TLSv1.3",
  cipher: "TLS_AES_128_GCM_SHA256",
  host: "global",
  vpce: false,
  key: "long_term",
  console: false,
};
const NET = hex(99);
const SRC: EventSrc = { ip_class: "unknown", ip_h: hex(98), net_h: NET, asn: 64500 };

function call(
  min: number,
  name: string,
  p: Partial<EventPrincipal>,
  over: { conn?: EventConn | undefined; src?: Partial<EventSrc>; ua?: EventRecord["ua_class"] } = {},
): EventRecord {
  const base = event();
  const e = {
    ...base,
    tid: tid(),
    time: new Date(START + min * 60_000).toISOString(),
    event_name: name,
    read_only: true,
    request: {},
    resources: [],
    ua_class: over.ua ?? base.ua_class,
    src: { ...SRC, ...over.src },
    principal: { ...base.principal, ...p },
    ...("conn" in over ? (over.conn === undefined ? {} : { conn: over.conn }) : { conn: CONN }),
  } as EventRecord;
  delete (e as { response_ref?: unknown }).response_ref;
  return e;
}

const NAMES = ["ListUsers", "GetUser", "ListRoles", "ListPolicies"];
const run = (p: Partial<EventPrincipal>, at = 0, over: Parameters<typeof call>[3] = {}): EventRecord[] =>
  NAMES.map((name, i) => call(at + i, name, p, over));

function storeOf(events: readonly EventRecord[]): EvidenceStore {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-09T00:00:00Z",
    horizon: "2026-09-09T00:00:00Z",
    evidence: [],
    events,
    findings: [],
    history: { baseline: [], resolved: [] },
    aggregates: aggregates(),
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
  });
}

const verdict = (o: CheckOutcome): string => (o.reason === undefined ? o.status : `${o.status}:${o.reason}`);
const PAIR = ["user-1", "user-2"];
const check = (t: string, store: EvidenceStore, a = "user-1", b = "user-2"): CheckOutcome =>
  checkClaim({ t, a, b }, { closure: [a, b] }, store);

describe("same_tooling", () => {
  it("confirms one complete fingerprint and one call sequence, whatever the user agent says", () => {
    const o = check("same_tooling", storeOf([...run(A), ...run(B, 30, { ua: "python_requests" })]));
    expect(verdict(o)).toBe("confirmed");
    expect(o.defect).toBe(false);
    expect(o.cites[0]?.fields).toContain("conn.cipher");
  });

  it("rejects disjoint complete fingerprints; cannot check missing TLS facts or another call sequence", () => {
    const other = { ...CONN, cipher: "ECDHE-RSA-AES128-GCM-SHA256" as const };
    expect(verdict(check("same_tooling", storeOf([...run(A), ...run(B, 30, { conn: other })])))).toBe(
      "rejected:MISMATCH",
    );
    expect(verdict(check("same_tooling", storeOf([...run(A), ...run(B, 30, { conn: undefined })])))).toBe(
      "undecidable:FIELD_ABSENT",
    );
    const reordered = [...NAMES].reverse().map((name, i) => call(30 + i, name, B));
    expect(verdict(check("same_tooling", storeOf([...run(A), ...reordered])))).toBe("undecidable:NOT_COVERED");
  });

  it("does not take one identity for two", () => {
    expect(verdict(check("same_tooling", storeOf(run(A)), "user-1", "user-1"))).toBe("rejected:MISMATCH");
  });
});

describe("overlapping_sessions", () => {
  it("confirms overlapping windows from one /24 or one attributable AS outside the estate's egress", () => {
    expect(verdict(check("overlapping_sessions", storeOf([...run(A), ...run(B, 2)])))).toBe("confirmed");
    const otherNet = { net_h: hex(97) };
    expect(verdict(check("overlapping_sessions", storeOf([...run(A), ...run(B, 2, { src: otherNet })])))).toBe(
      "confirmed",
    );
  });

  it("cannot check windows apart, the estate's own egress, AWS's addresses or another network", () => {
    const cases: [string, EventRecord[]][] = [
      ["apart", [...run(A), ...run(B, 120)]],
      [
        "egress",
        [...run(A, 0, { src: { ip_class: "org_egress" } }), ...run(B, 2, { src: { ip_class: "org_egress" } })],
      ],
      ["aws", [...run(A, 0, { src: { ip_class: "aws_cloud" } }), ...run(B, 2, { src: { ip_class: "aws_cloud" } })]],
      ["elsewhere", [...run(A), ...run(B, 2, { src: { net_h: hex(97), asn: 64501 } })]],
    ];
    for (const [why, events] of cases) {
      expect(verdict(check("overlapping_sessions", storeOf(events))), why).toBe("undecidable:NOT_COVERED");
    }
  });
});

describe("same_origin_asn", () => {
  it("confirms one AS that is not AWS's, the estate's or a shared provider's", () => {
    expect(verdict(check("same_origin_asn", storeOf([...run(A), ...run(B, 300, { src: { net_h: hex(97) } })])))).toBe(
      "confirmed",
    );
  });

  it("is never a no: a shared provider, AWS, the egress or no table at all only cannot be checked", () => {
    const shared = [...SHARED_PROVIDER_ASNS][0] as number;
    const cases: [string, EventRecord[], string][] = [
      ["shared", [...run(A, 0, { src: { asn: shared } }), ...run(B, 9, { src: { asn: shared } })], "NOT_COVERED"],
      ["aws", [...run(A, 0, { src: { ip_class: "aws_cloud" } }), ...run(B, 9)], "NOT_COVERED"],
      ["egress", [...run(A, 0, { src: { ip_class: "org_egress" } }), ...run(B, 9)], "NOT_COVERED"],
      [
        "no table",
        [...run(A, 0, { src: { asn: undefined } }), ...run(B, 9, { src: { asn: undefined } })],
        "FIELD_ABSENT",
      ],
    ];
    for (const [why, events, reason] of cases) {
      const store = storeOf(
        events.map((e) =>
          e.src.asn === undefined ? { ...e, src: { ip_class: e.src.ip_class, ip_h: e.src.ip_h } } : e,
        ),
      );
      expect(verdict(check("same_origin_asn", store)), why).toBe(`undecidable:${reason}`);
    }
  });
});

describe("linked only", () => {
  const DECIDED: CaseDecided = {
    status: "suspected",
    severity: "high",
    severity_because: null,
    confidence: {
      level: "weak",
      basis: { statements_confirmed: 0, claim_kinds: 0, evidence_records: 0, independent_sources: 0, undecidable: 0 },
    },
  };

  it("joins the other principals as linked, never lineage, and never makes a swarm of them", () => {
    // A lone origin and two principals that share its tooling, its network and its AS: three kinds confirm.
    const events = [...run(A), ...run(B, 1), ...run(C, 2)];
    const store = storeOf(events);
    const origin = events[0] as EventRecord;
    const seed = {
      case_id: "b".repeat(64),
      seed_findings: [],
      seeds_elided: 0,
      seed_refs: [origin.tid],
      seed_handles: [],
      lineage_keys: [`credential_lineage:${A.access_key_h}`],
      trigger: "new_finding",
      self: false,
      planner_eligible: true,
      shape: {},
      last_seed_at: origin.time,
    } as unknown as CaseSeed;
    const c = buildCase(
      {
        seed,
        statements: [],
        decided: DECIDED,
        prior: [],
        holds: [],
        coverage: { tick_ms: 300_000, verified: true, source_dark: false },
      },
      store,
    );
    const kinds = new Set(c.timeline.map((t) => t.sentence.id));
    for (const k of ["claim.same_tooling", "claim.overlapping_sessions", "claim.same_origin_asn"]) {
      expect(kinds.has(k as never), k).toBe(true);
    }
    const byHandle = (h: string) => c.actors.find((a) => a.kind === "principal" && a.value === h);
    expect(byHandle("user-1")?.entry).toBe("lineage");
    expect(byHandle("user-2")?.entry).toBe("linked");
    expect(byHandle("user-3")?.entry).toBe("linked");
    expect(c.swarm).toBeNull();
    // Even given as statements code made, the pairwise kinds count no linked actor toward the 3.
    const statements: CaseStatement[] = (["same_tooling", "overlapping_sessions", "same_origin_asn"] as const).map(
      (t) => ({ claim: { t, a: origin.tid, b: "user-2" }, status: "confirmed", proposed_by: "code", cites: [] }),
    );
    expect(
      swarmOf({ origin: origin.tid, actors: c.actors, statements, protected_h: [], tick_ms: 300_000 }, store),
    ).toBeNull();
  });

  it("are proposable in the planner's shape", () => {
    for (const t of ["same_tooling", "overlapping_sessions", "same_origin_asn"]) {
      expect(PlannerClaim.safeParse({ t, a: PAIR[0], b: PAIR[1] }).success, t).toBe(true);
    }
  });
});

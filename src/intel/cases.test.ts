import { describe, expect, it } from "vitest";
import { ACCOUNT, event, finding, RUN_ID } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import { eidFor } from "../model/evidence.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import { OPEN_STATES } from "../model/finding-counts.js";
import type { Sev } from "../model/primitives.js";
import { INTEL_CODES } from "../rules/selfcodes/intel.js";
import {
  buildCaseSeeds,
  CASE_INVESTIGATE_MIN,
  CASE_QUIET_DAYS,
  CASE_SEED_FINDINGS_MAX,
  type CaseSeed,
  caseClosed,
  casesSkippedSignal,
  reseedOf,
} from "./cases.js";
import { buildEvidenceStore, type EvidenceStore } from "./store.js";

// case seeds. Candidates are grouped by actor first (a shared credential or session lineage), ranked by
// attack shape before severity, all investigated up to at least 200, and those past the bound are named. Ember, tamper,
// alert-cut, bait and self cases never go to the planner.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (n: number): string => n.toString(16).padStart(32, "0");
const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + min * 60_000).toISOString();

function ev(n: number, key: string, over: Partial<EventRecord> = {}, issuer?: string): EventRecord {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      time: T(n),
      event_name: "ListUsers",
      read_only: true,
      request: {},
      response_ref: undefined,
      resources: [],
      ...over,
      principal: {
        ...base.principal,
        arn_h: h(1000 + n),
        handle: `user-${n}`,
        access_key_h: key,
        ...(issuer === undefined ? {} : { session_issuer_h: issuer, type: "AssumedRole" }),
      },
    }),
  ) as EventRecord;
}

interface F {
  n: number;
  rule?: string;
  state?: Finding["state"];
  sev?: Sev;
  tids?: string[];
  facts?: Finding["facts"];
  at?: string;
  mode?: Finding["mode"];
  user?: string;
}
function fnd(o: F): Finding {
  const base = finding();
  const rule = o.rule ?? "V-004";
  const fingerprint = fingerprintFor(rule as Finding["rule_id"], 1, [`seed-${o.n}`]);
  const state = o.state ?? "NEW";
  const sev = o.sev ?? "high";
  return {
    ...base,
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: rule as Finding["rule_id"],
    mode: o.mode ?? "log",
    state,
    severity: { floor: sev, ceiling: sev, assigned: sev, reasons: [] },
    first_seen: o.at ?? T(o.n),
    last_seen: o.at ?? T(o.n),
    resources: [{ handle: o.user ?? "user-7", type: "AWS::IAM::User", asset_class: "identity" }],
    evidence: (o.tids ?? [tid(o.n)]).map((ref) => ({ ref, fields: ["event_name"], ahash_at_eval: "a".repeat(64) })),
    facts: o.facts ?? {},
    ...(state === "CHANGED"
      ? { change: [{ path: "material.x", from_hash: "a".repeat(64), to_hash: "b".repeat(64) }] }
      : {}),
  } as Finding;
}

function storeOf(findings: Finding[], events: EventRecord[]): EvidenceStore {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-08T09:10:00Z",
    horizon: "2026-09-08T09:00:00Z",
    evidence: [],
    events,
    findings,
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
  });
}

const KB = h(1); // the bait writer's key
const KA = h(2);
const KC = h(3);
const KD = h(4);

describe("actor grouping", () => {
  it("collapses 13 bait writes by one credential into one case about that credential", () => {
    const events = Array.from({ length: 13 }, (_x, i) =>
      ev(i + 1, KB, { event_name: "TagResource", read_only: false }),
    );
    const findings = events.map((e, i) => fnd({ n: i + 1, rule: "V-044", tids: [e.tid] }));
    const { cases } = buildCaseSeeds(storeOf(findings, events), []);
    expect(cases).toHaveLength(1);
    const [c] = cases as [CaseSeed];
    expect(c.trigger).toBe("bait");
    expect(c.seed_findings).toHaveLength(13);
    expect(c.lineage_keys).toContain(`credential_lineage:${KB}`);
    expect(c.planner_eligible).toBe(false);
  });

  it("keeps unrelated actors apart and joins a shared session lineage", () => {
    const ROLE = h(9);
    const events = [ev(1, KA), ev(2, KC), ev(3, KD, {}, ROLE), ev(4, KD, {}, ROLE)];
    const findings = events.map((e, i) => fnd({ n: i + 1, tids: [e.tid] }));
    const { cases } = buildCaseSeeds(storeOf(findings, events), []);
    expect(cases.map((c) => c.seed_findings.length).sort()).toEqual([1, 1, 2]);
  });

  it("takes every member of a candidate group as a seed", () => {
    const events = [ev(1, KA), ev(2, KC)];
    const findings = [fnd({ n: 1, tids: [tid(1)] }), fnd({ n: 2, sev: "low", tids: [tid(2)] })];
    const group = {
      gid: "g-01",
      key: { kind: "principal" as const, h: h(7) },
      window: [T(0), T(5)] as [string, string],
      fids: findings.map((f) => f.finding_id),
      tids: [tid(1), tid(2)],
      chain: [],
    };
    const { cases } = buildCaseSeeds(storeOf(findings, events), [group]);
    expect(cases).toHaveLength(1);
    expect(cases[0]?.seed_findings).toHaveLength(2);
  });
});

describe("candidates", () => {
  it("seeds only new, changed or reopened findings at medium or above, never the product's own health", () => {
    const events = [1, 2, 3, 4, 5, 6].map((n) => ev(n, h(100 + n)));
    const findings = [
      fnd({ n: 1, sev: "medium" }),
      fnd({ n: 2, sev: "low" }),
      fnd({ n: 3, state: "PERSISTING" }),
      fnd({ n: 4, state: "REOPENED" }),
      fnd({ n: 5, state: "CHANGED" }),
      fnd({ n: 6, mode: "meta", rule: "V-025" }),
    ];
    const { cases } = buildCaseSeeds(storeOf(findings, events), []);
    expect(cases.flatMap((c) => c.seed_findings).sort()).toEqual(
      [findings[0], findings[3], findings[4]].map((f) => f?.finding_id).sort(),
    );
  });

  it("seeds an ember touch in any open state, a composite anomaly and a severe GuardDuty finding", () => {
    const events = [1, 2, 3, 4, 5, 6, 7].map((n) => ev(n, h(200 + n)));
    const findings = [
      fnd({ n: 1, rule: "V-045", state: "PERSISTING", sev: "low" }),
      fnd({ n: 2, rule: "V-043", sev: "low", facts: { check: "COMPOSITE" } }),
      fnd({ n: 3, rule: "V-043", sev: "medium", facts: { check: "NEW_REGION" } }),
      fnd({ n: 4, rule: "V-008", sev: "low" }),
      fnd({ n: 5, rule: "V-008", state: "PERSISTING" }),
      fnd({ n: 6, rule: "V-019a", sev: "low", state: "PERSISTING", facts: { gd_severity: 8 } }),
      fnd({ n: 7, rule: "V-019a", sev: "low", state: "PERSISTING", facts: { gd_severity: 5 } }),
    ];
    const { cases } = buildCaseSeeds(storeOf(findings, events), []);
    const byTrigger = Object.fromEntries(cases.map((c) => [c.trigger, c.seed_findings.length]));
    expect(byTrigger).toEqual({ ember: 1, anomaly: 1, guardduty: 1 });
  });

  it("seeds a guardduty case from every open V-019 triage row, persisting or not", () => {
    const events = [ev(1, h(501)), ev(2, h(502))];
    const findings = [
      fnd({ n: 1, rule: "V-019", state: "PERSISTING", facts: { check: "GD_SEVERE", gd_severity: 7.5 } }),
      fnd({ n: 2, rule: "V-019", facts: { check: "GD_ARCHIVED", gd_severity: 8 } }),
    ];
    const { cases } = buildCaseSeeds(storeOf(findings, events), []);
    expect(cases.map((c) => c.trigger).sort()).toEqual(["guardduty", "new_finding"]);
  });
});

describe("case ids", () => {
  it("is the earliest seed's fingerprint, kept when a later seed joins", () => {
    const events = [ev(1, KA), ev(2, KA)];
    const early = fnd({ n: 1, tids: [tid(1)], at: T(1) });
    const late = fnd({ n: 2, tids: [tid(2)], at: T(30) });
    const alone = buildCaseSeeds(storeOf([early], [ev(1, KA)]), []).cases[0];
    const merged = buildCaseSeeds(storeOf([late, early], events), []).cases[0];
    expect(alone?.case_id).toBe(early.fingerprint);
    expect(merged?.case_id).toBe(early.fingerprint);
    expect(merged?.case_id).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("ranking by attack shape", () => {
  it("puts an ember case first, then deeper mint chains, then more mints, then severity, then NEW before CHANGED", () => {
    const K1 = h(11);
    const K2 = h(12);
    const K3 = h(13);
    const events = [
      // A two-step mint chain: mints mints is used.
      ev(1, K1, { event_name: "CreateAccessKey", read_only: false, response_ref: { access_key_h: K2 } }),
      ev(2, K2, { event_name: "CreateAccessKey", read_only: false, response_ref: { access_key_h: K3 } }),
      ev(3, K3),
      // One mint.
      ev(4, h(14), { event_name: "CreateAccessKey", read_only: false, response_ref: { access_key_h: h(15) } }),
      ev(5, h(15)),
      // No mints: a critical, a high NEW, a high CHANGED, an ember touch at low.
      ev(6, h(16)),
      ev(7, h(17)),
      ev(8, h(18)),
      ev(9, h(19)),
    ];
    const findings = [
      fnd({ n: 1, sev: "medium", tids: [tid(1), tid(2), tid(3)] }),
      fnd({ n: 4, sev: "medium", tids: [tid(4), tid(5)] }),
      fnd({ n: 6, sev: "critical", tids: [tid(6)] }),
      fnd({ n: 7, sev: "high", state: "CHANGED", tids: [tid(7)] }),
      fnd({ n: 8, sev: "high", tids: [tid(8)] }),
      fnd({ n: 9, rule: "V-045", sev: "low", tids: [tid(9)] }),
    ];
    const { cases } = buildCaseSeeds(storeOf(findings, events), []);
    expect(cases.map((c) => c.seed_findings[0])).toEqual(
      [findings[5], findings[0], findings[1], findings[2], findings[4], findings[3]].map((f) => f?.finding_id),
    );
    expect(cases[1]?.shape.lineage_depth).toBe(2);
    expect(cases[2]?.shape.mint_events).toBe(1);
  });

  it("does not depend on input order", () => {
    const events = [1, 2, 3, 4].map((n) => ev(n, h(300 + n)));
    const findings = [1, 2, 3, 4].map((n) => fnd({ n, sev: n % 2 === 0 ? "high" : "medium" }));
    const a = buildCaseSeeds(storeOf(findings, events), []);
    const b = buildCaseSeeds(storeOf([...findings].reverse(), [...events].reverse()), []);
    expect(b).toEqual(a);
  });
});

describe("the 200 bound", () => {
  it("investigates at least 200 cases and names every case past the bound", () => {
    const events = Array.from({ length: 205 }, (_x, i) => ev(i + 1, h(1000 + i)));
    const findings = events.map((_e, i) => fnd({ n: i + 1, sev: i < 5 ? "medium" : "high" }));
    const out = buildCaseSeeds(storeOf(findings, events), []);
    expect(out.cases).toHaveLength(CASE_INVESTIGATE_MIN);
    expect(out.skipped).toHaveLength(5);
    expect(new Set(out.skipped)).toEqual(new Set(findings.slice(0, 5).map((f) => f.fingerprint)));
    const signal = casesSkippedSignal(out.skipped, ACCOUNT);
    expect(signal).toEqual({ code: "INTEL_CASES_SKIPPED", account: ACCOUNT, facts: { cases_skipped: 5 } });
    expect(INTEL_CODES.INTEL_CASES_SKIPPED.band).toEqual(["medium", "medium"]);
    expect(casesSkippedSignal([], ACCOUNT)).toBeNull();
  });

  it("never caps below 200", () => {
    expect(() => buildCaseSeeds(storeOf([], []), [], { limit: 199 })).toThrow(RangeError);
    expect(buildCaseSeeds(storeOf([], []), [], { limit: 400 }).skipped).toEqual([]);
  });
});

describe("planner eligibility", () => {
  it("never sends an ember, tamper, alert-cut, bait or self case to the planner", () => {
    const rules: [string, Finding["facts"]][] = [
      ["V-045", {}],
      ["V-002", {}],
      ["V-024", { check: "ALERT_CUT_EVENT" }],
      ["V-044", {}],
      ["V-024", { check: "SELF_ALARM_PATH_CUT" }],
      ["V-004", {}],
    ];
    const events = rules.map((_r, i) => ev(i + 1, h(400 + i)));
    const findings = rules.map(([rule, facts], i) => fnd({ n: i + 1, rule, facts }));
    const { cases } = buildCaseSeeds(storeOf(findings, events), []);
    const eligible = cases.filter((c) => c.planner_eligible).map((c) => c.seed_findings[0]);
    expect(eligible).toEqual([findings[5]?.finding_id]);
    expect(cases.find((c) => c.seed_findings[0] === findings[4]?.finding_id)?.self).toBe(true);
  });

  it("makes a case ineligible when a bait seed joins it", () => {
    const events = [ev(1, KA), ev(2, KA)];
    const findings = [fnd({ n: 1, tids: [tid(1)] }), fnd({ n: 2, rule: "V-044", tids: [tid(2)] })];
    const [c] = buildCaseSeeds(storeOf(findings, events), []).cases;
    expect(c?.trigger).toBe("bait");
    expect(c?.planner_eligible).toBe(false);
  });
});

describe("the last activity of a case", () => {
  const LATER = "2026-09-08T09:10:00Z";
  const dated = (f: Finding, events: EventRecord[] = [], state: Finding["state"] = "PERSISTING"): string | undefined =>
    reseedOf([f.fingerprint], storeOf([{ ...f, state, last_seen: LATER } as Finding], events))?.last_seed_at;

  it("is the newest judged call, never the run that read the finding again", () => {
    const calls = [ev(1, KA), ev(5, KA)];
    expect(dated(fnd({ n: 1, tids: calls.map((e) => e.tid) }), calls)).toBe(T(5));
  });

  it("moves with a new call", () => {
    const calls = [ev(1, KA), ev(5, KA), ev(90, KA)];
    expect(dated(fnd({ n: 1, tids: calls.map((e) => e.tid) }), calls)).toBe(T(90));
  });

  it("is the run that first saw it when its calls were delivered late", () => {
    const calls = [ev(1, KA), ev(5, KA)];
    const late = { ...fnd({ n: 1, tids: calls.map((e) => e.tid) }), first_seen: T(30) } as Finding;
    expect(dated(late, calls)).toBe(T(30));
  });

  it("counts the calls a capped finding groups and does not cite", () => {
    expect(dated(fnd({ n: 1, tids: [tid(1)], facts: { last_call_at: T(40) } }), [ev(1, KA)])).toBe(T(40));
  });

  it("is when a standing condition was first seen, and this run when the condition changed", () => {
    const posture = fnd({ n: 1, mode: "diff", tids: [eidFor("ec2.instance", ACCOUNT, "us-east-1", "i-1")] });
    expect(dated(posture)).toBe(T(1));
    const change = [{ path: "material.x", from_hash: "a".repeat(64), to_hash: "b".repeat(64) }];
    expect(dated({ ...posture, change }, [], "CHANGED")).toBe(LATER);
  });
});

describe("closing", () => {
  it("closes a case with no new seed for 7 days by aws_now", () => {
    const [c] = buildCaseSeeds(storeOf([fnd({ n: 1 })], [ev(1, KA)]), []).cases as [CaseSeed];
    const at = Date.parse(c.last_seed_at);
    expect(caseClosed(c, new Date(at + (CASE_QUIET_DAYS * 24 - 1) * 3_600_000).toISOString())).toBe(false);
    expect(caseClosed(c, new Date(at + CASE_QUIET_DAYS * 24 * 3_600_000).toISOString())).toBe(true);
  });
});

// A credential found in a pod's config is a condition: it cites inventory only, and holds its key as a fact.
describe("a case seeded again, and the open findings that share its credential", () => {
  const POD = eidFor("ec2.instance", ACCOUNT, "us-east-1", "i-0123456789abcdef0");
  const actor = fnd({ n: 1, state: "PERSISTING" });
  const pod = (n: number, over: Partial<F> = {}): Finding =>
    fnd({ n, rule: "V-001", mode: "state", state: "PERSISTING", tids: [POD], facts: { credential_h: KA }, ...over });
  const members = (others: Finding[], events = [ev(1, KA)], elsewhere?: readonly string[]) => {
    const again = reseedOf([actor.fingerprint], storeOf([actor, ...others], events), [], elsewhere);
    return [...(again?.seed_findings ?? [])].sort();
  };
  const ids = (...fs: Finding[]) => fs.map((f) => f.finding_id).sort();

  it("joins the pod's exposed credential to the actor's case when both persist", () => {
    const store = storeOf([actor, pod(2)], [ev(1, KA)]);
    // Nothing is fresh, so no seed of this run brings the two together.
    expect(buildCaseSeeds(store, []).cases).toEqual([]);
    expect(members([pod(2)])).toEqual(ids(actor, pod(2)));
  });

  it.each(["UNOBSERVED", "LEARNING"] as const)("a matching %s finding cannot join or raise severity", (state) => {
    const candidate = pod(2, { state, sev: "critical" });
    const again = reseedOf([actor.fingerprint], storeOf([actor, candidate], [ev(1, KA)]));
    expect(again?.seed_findings).toEqual([actor.finding_id]);
    expect(again?.shape.max_severity).toBe("high");
  });

  it.each([...OPEN_STATES])("an open match (%s) joins and can raise severity", (state) => {
    const candidate = pod(2, { state, sev: "critical" });
    const again = reseedOf([actor.fingerprint], storeOf([actor, candidate], [ev(1, KA)]));
    expect(again?.seed_findings).toEqual([actor.finding_id, candidate.finding_id]);
    expect(again?.shape.max_severity).toBe("critical");
  });

  it("counts a finding reached through two credentials once", () => {
    const events = [ev(1, KA), ev(2, KB)];
    const both = [tid(1), tid(2)];
    const owner = fnd({ n: 1, state: "PERSISTING", tids: both });
    const match = fnd({ n: 2, state: "PERSISTING", tids: both });
    const again = reseedOf([owner.fingerprint], storeOf([owner, match], events));
    expect(again?.seed_findings).toEqual([owner.finding_id, match.finding_id]);
  });

  it("never joins on another credential, a session, a principal or a resource", () => {
    const e = ev(1, KA);
    const others = [
      pod(2, { facts: { credential_h: KB } }),
      pod(3, { facts: { session_h: KA } }),
      pod(4, { facts: { principal_h: e.principal.arn_h } }),
      pod(5, { facts: {} }),
    ];
    expect(members(others, [e])).toEqual(ids(actor));
  });

  it("leaves out a finding that is closed, meta, history or held by another case", () => {
    const closed = [{ ...pod(10, { state: "RESOLVED" }), resolved_at: T(5) } as Finding, pod(11, { state: "SHADOW" })];
    const meta = pod(20, { mode: "meta" });
    const history = pod(21, { facts: { credential_h: KA, before_install: true } });
    expect(members([...closed, meta, history])).toEqual(ids(actor));
    expect(members([pod(2)], undefined, [pod(2).fingerprint])).toEqual(ids(actor));
  });

  it("is no case when only the shared credential is left, and never pushes its own finding past the cap", () => {
    expect(reseedOf([actor.fingerprint], storeOf([pod(2)], []))).toBeNull();
    const many = Array.from({ length: 40 }, (_, i) => pod(100 + i, { at: T(-i) }));
    expect(members(many)).toEqual(ids(actor, ...many.slice(1 - CASE_SEED_FINDINGS_MAX)));
  });
});

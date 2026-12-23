import { describe, expect, it } from "vitest";
import * as Console from "../console/model/cases.js";
import { ACCOUNT, event, evidence, finding, RUN_ID } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import { cite, citeEvent } from "../rules/build.js";
import { ACTOR_ENTRIES, ACTOR_KINDS, ACTOR_ROLES, type Actor } from "./actor.js";
import {
  buildCase,
  buildCases,
  CASE_PHASES,
  CASE_STATUSES,
  type CaseDecided,
  type CaseInput,
  type CaseStatement,
  CONFIDENCE_LEVELS,
  caseAccount,
  caseIdentities,
  caseIdentity,
  headFinding,
  headlineOf,
  type PriorCase,
  redirects,
} from "./casefile.js";
import { buildCaseSeeds, type CaseSeed } from "./cases.js";
import { type Claim, checkClaim } from "./claims.js";
import { renderSentence } from "./sentences.js";
import { buildEvidenceStore, type EvidenceStore } from "./store.js";

// the shared Case and Actor records, from a case seed and the statements checked
// about it. Properties: the id survives merges whatever the order; an actor joined only by a network claim is never
// lineage; a planner's statement never moves the headline; the record does not depend on the order statements arrive
// in; lost coverage is never quiet.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (c: string): string => c.repeat(32);
const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + min * 60_000).toISOString();

const U7 = h("1");
const U8 = h("2");
const U9 = h("3");
const K7 = h("5");
const K8 = h("6");
const K_S = h("7");
const K9 = h("8");
const IP = h("9");

function ev(
  n: number,
  min: number,
  over: Partial<EventRecord>,
  principal: Partial<EventRecord["principal"]>,
): EventRecord {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      time: T(min),
      request: { signed_network: "outside" },
      response_ref: undefined,
      resources: [],
      src: { ip_class: "tor_exit", ip_h: IP },
      ...over,
      principal: { ...base.principal, ...principal },
    }),
  ) as EventRecord;
}

const as7 = { arn_h: U7, handle: "user-7", access_key_h: K7 };
const as8 = { arn_h: U8, handle: "user-8", access_key_h: K8 };
const E = {
  mint: ev(
    1,
    0,
    {
      event_name: "CreateAccessKey",
      response_ref: { access_key_h: K8 },
      resources: [{ type: "AWS::IAM::User", arn_h: U8, handle: "res-2" }],
    },
    as7,
  ),
  secret: ev(
    2,
    5,
    {
      event_source: "secretsmanager.amazonaws.com",
      event_name: "GetSecretValue",
      read_only: true,
      resources: [{ type: "AWS::SecretsManager::Secret", arn_h: h("a"), handle: "res-5" }],
    },
    as8,
  ),
  session: ev(
    3,
    10,
    {
      event_source: "sts.amazonaws.com",
      event_name: "GetSessionToken",
      read_only: true,
      response_ref: { access_key_h: K_S },
    },
    as8,
  ),
  cut: ev(
    4,
    30,
    { event_source: "guardduty.amazonaws.com", event_name: "DeleteDetector" },
    { ...as8, access_key_h: K_S },
  ),
  // Someone else from the same address with the same client.
  other: ev(5, 40, { event_name: "ListUsers", read_only: true }, { arn_h: U9, handle: "user-9", access_key_h: K9 }),
};
const EVENTS = Object.values(E);

function fnd(n: number, rule: string, tids: string[], at: string, facts: Finding["facts"] = {}): Finding {
  const fingerprint = fingerprintFor(rule as Finding["rule_id"], 1, [`cs-${n}`]);
  return {
    ...finding(),
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: rule as Finding["rule_id"],
    first_seen: at,
    last_seen: at,
    evidence: tids.map((ref) => ({ ref, fields: ["event_name"], ahash_at_eval: "a".repeat(64) })),
    facts,
  } as Finding;
}
const F1 = fnd(1, "V-004", [E.mint.tid], T(0));
const F2 = fnd(2, "V-024", [E.session.tid, E.cut.tid], T(30), { check: "ALERT_CUT_EVENT" });

const STORE: EvidenceStore = buildEvidenceStore({
  run_id: RUN_ID,
  profile: "full",
  aws_now: "2026-09-08T09:10:00Z",
  horizon: "2026-09-08T09:00:00Z",
  evidence: [],
  events: EVENTS,
  findings: [F1, F2],
  history: { baseline: [], resolved: [] },
  aggregates: null,
  coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
});
const SEED = buildCaseSeeds(STORE, []).cases[0] as CaseSeed;
const CLOSURE = { closure: [...SEED.seed_handles, ...EVENTS.map((e) => e.tid), "user-7", "user-8", "user-9"] };

function code(claim: Claim): CaseStatement {
  const o = checkClaim(claim, CLOSURE, STORE);
  return { claim, status: o.status, proposed_by: "code", cites: o.cites };
}
const S = {
  minted: code({ t: "minted", parent: "user-7", child: E.secret.tid }),
  outside: code({ t: "from_outside", tid: E.mint.tid }),
  tamper: code({ t: "followed_by_tamper", anchor: E.mint.tid, within_minutes: 60 }),
  same_source: code({ t: "same_source", a: E.mint.tid, b: E.other.tid }),
  refused: code({ t: "not_deployer", tid: tid(99) }),
  // A planner's confirmed statement: it renders, it never names the pattern.
  planner: {
    claim: { t: "first_use", principal: "user-7", dimension: "network", value: E.mint.tid },
    status: "confirmed",
    proposed_by: "t4",
    cites: [citeEvent(E.mint, ["principal.arn_h", "src.net_h"])],
  } as CaseStatement,
};
const STATEMENTS = Object.values(S);

const DECIDED: CaseDecided = {
  status: "active_attack",
  severity: "critical",
  severity_because: null,
  confidence: {
    level: "strong",
    basis: { statements_confirmed: 4, claim_kinds: 4, evidence_records: 5, independent_sources: 1, undecidable: 0 },
  },
};
function input(over: Partial<CaseInput> = {}): CaseInput {
  return {
    seed: SEED,
    statements: STATEMENTS,
    decided: DECIDED,
    prior: [],
    holds: [],
    coverage: { tick_ms: 300_000, verified: true, source_dark: false },
    ...over,
  };
}
it("opens an inventory-only case at the cited observation, even when the finding was made later", () => {
  const record = { ...evidence(), observed_at: T(1) };
  const later = { ...F1, first_seen: T(6), last_seen: T(6), evidence: [cite(record, ["material.Path"])] };
  const store = buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: T(10),
    horizon: T(0),
    evidence: [record],
    events: [],
    findings: [later],
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: STORE.coverage,
  });
  const seed = { ...SEED, seed_findings: [later.finding_id], seed_refs: [record.eid], last_seed_at: T(6) };
  const result = buildCase(input({ seed, statements: [] }), store);
  expect(result.opened_at).toBe(record.observed_at);
  expect(result.updated_at).toBe(T(6));
});

const CASE = buildCase(input(), STORE);
const actor = (value: string): Actor | undefined => CASE.actors.find((a) => a.value === value);

// A seeded shuffle, so the property loops are deterministic.
function shuffle<T>(xs: readonly T[], seed: number): T[] {
  const out = [...xs];
  let s = seed;
  for (let i = out.length - 1; i > 0; i--) {
    s = (s * 1103515245 + 12345) % 2147483648;
    const j = s % (i + 1);
    [out[i], out[j]] = [out[j] as T, out[i] as T];
  }
  return out;
}

describe("the statements are real checker output", () => {
  it("confirms the scenario's code statements and refuses the unknown ref", () => {
    expect([S.minted, S.outside, S.tamper, S.same_source].map((s) => s.status)).toEqual([
      "confirmed",
      "confirmed",
      "confirmed",
      "confirmed",
    ]);
    expect(S.refused.status).toBe("rejected");
  });
});

describe("Case", () => {
  it("is one case about the credential lineage, headed by its code pattern on the origin principal", () => {
    expect(SEED.seed_findings).toEqual([F1.finding_id, F2.finding_id]);
    expect(CASE.headline).toEqual({
      id: "headline.credential_theft_chain",
      slots: { subject: "user-7", account: ACCOUNT },
    });
    expect(CASE.status).toBe("active_attack");
    expect(CASE.findings).toEqual(SEED.seed_findings);
  });

  it("never lets a planner statement name the headline, but keeps it on the timeline as the planner's", () => {
    const onlyPlanner = buildCase(input({ statements: [S.planner, S.outside] }), STORE);
    // No code pattern names it: the seed finding says what happened, the origin principal who did it.
    expect(onlyPlanner.headline).toEqual({
      id: "headline.finding",
      slots: { title: F1.title, subject: "user-7", account: ACCOUNT },
    });
    expect(CASE.timeline.filter((t) => t.proposed_by === "t4").map((t) => t.sentence.id)).toEqual(["claim.first_use"]);
  });

  it("puts only confirmed statements on the timeline, each a sentence the table renders", () => {
    expect(CASE.timeline).toHaveLength(5);
    expect(CASE.timeline.map((t) => t.sentence.id)).not.toContain("claim.not_deployer");
    for (const t of CASE.timeline) {
      expect(() => renderSentence(t.sentence.id, t.sentence.slots)).not.toThrow();
      expect(t.cites.length).toBeGreaterThan(0);
    }
    expect(() => renderSentence(CASE.headline.id, CASE.headline.slots)).not.toThrow();
  });

  it("names the minted credential and timestamps the issuing call, while retaining the later use as evidence", () => {
    const mint = CASE.timeline.find((row) => row.sentence.id === "claim.minted_by");
    expect(mint).toMatchObject({
      at: E.mint.time,
      sentence: {
        slots: { parent: E.mint.principal.handle, child: actor("cred-2")?.value, action: E.mint.event_name },
      },
      cites: [E.mint.tid, E.secret.tid],
    });
  });

  it("does not depend on the order statements arrive in", () => {
    for (let seed = 1; seed <= 25; seed++) {
      expect(buildCase(input({ statements: shuffle(STATEMENTS, seed) }), STORE)).toEqual(CASE);
    }
  });

  it("names what stays exposed outside AWS: the minted key and the secret the lineage read", () => {
    expect(CASE.still_exposed.map((x) => [x.kind, x.subject])).toEqual([
      ["access_key", actor("cred-2")?.value],
      ["secret", "res-5"],
    ]);
    expect(CASE.still_exposed.every((x) => x.do === "rotate_outside_aws")).toBe(true);
  });
});

describe("Actor.entry", () => {
  it("makes the seed principals and keys, what they minted and what used it lineage", () => {
    expect(actor("user-7")).toMatchObject({ kind: "principal", entry: "lineage", role_in_case: "origin" });
    expect(actor("cred-1")).toMatchObject({
      kind: "access_key",
      entry: "lineage",
      role_in_case: "origin",
      generation: 0,
    });
    expect(actor("cred-2")).toMatchObject({
      kind: "access_key",
      entry: "lineage",
      role_in_case: "child",
      generation: 1,
    });
    expect(actor("sess-1")).toMatchObject({ kind: "session", entry: "lineage", role_in_case: "child", generation: 2 });
    expect(actor("user-8")).toMatchObject({ kind: "principal", entry: "lineage", role_in_case: "member" });
  });

  it("makes an actor joined only by a network claim linked, never lineage", () => {
    expect(actor("user-9")).toMatchObject({ entry: "linked" });
    expect(
      CASE.actors
        .filter((a) => a.entry === "linked")
        .map((a) => a.value)
        .sort(),
    ).toEqual(["cred-3", "user-9"]);
    // Without the same_source statement the other caller is not in the case at all.
    const without = buildCase(input({ statements: [S.minted, S.outside, S.tamper] }), STORE);
    expect(without.actors.map((a) => a.value)).not.toContain("user-9");
    // Lineage actors come first; every actor shows at least one record.
    const entries = CASE.actors.map((a) => a.entry);
    expect(entries).toEqual([...entries].sort((a, b) => Number(a === "linked") - Number(b === "linked")));
    for (const a of CASE.actors) expect(a.evidence.length).toBeGreaterThan(0);
  });

  it("keeps an actor's id stable across cases and builds", () => {
    const again = buildCase(input({ statements: [S.minted, S.same_source] }), STORE);
    for (const a of again.actors) expect(CASE.actors.find((b) => b.actor_id === a.actor_id)?.kind).toBe(a.kind);
    expect(new Set(CASE.actors.map((a) => a.actor_id)).size).toBe(CASE.actors.length);
  });
});

describe("case ids and merges", () => {
  it("is the earliest seed's fingerprint when no earlier case overlaps", () => {
    expect(CASE.case_id).toBe(F1.fingerprint);
    expect(CASE.merged_from).toEqual([]);
    expect(CASE.opened_at).toBe(T(0));
  });

  it("keeps the earliest-opened overlapping case's id and redirects the rest, whatever their order", () => {
    const X = "c".repeat(64);
    const A: PriorCase = {
      case_id: F2.fingerprint,
      merged_from: [X],
      opened_at: T(-120),
      seed_fingerprints: [F2.fingerprint],
    };
    const B: PriorCase = {
      case_id: F1.fingerprint,
      merged_from: [],
      opened_at: T(-60),
      seed_fingerprints: [F1.fingerprint],
    };
    const unrelated: PriorCase = {
      case_id: "d".repeat(64),
      merged_from: [],
      opened_at: T(-500),
      seed_fingerprints: ["d".repeat(64)],
    };
    for (let seed = 1; seed <= 12; seed++) {
      const c = buildCase(input({ prior: shuffle([A, B, unrelated], seed) }), STORE);
      expect(c.case_id).toBe(F2.fingerprint);
      expect(c.opened_at).toBe(T(-120));
      expect([...c.merged_from].sort()).toEqual([F1.fingerprint, X].sort());
      expect(redirects([c])).toEqual({ [F1.fingerprint]: F2.fingerprint, [X]: F2.fingerprint });
    }
  });

  it("gives one prior case to one seed when a run splits it: the other seed takes its own id and records the split", () => {
    // P held f1 and f2, joined by a mint event that has aged out of the window: this run seeds them apart.
    const P: PriorCase = {
      case_id: F1.fingerprint,
      merged_from: [],
      opened_at: T(-600),
      seed_fingerprints: [F1.fingerprint, F2.fingerprint],
    };
    const s1 = { ...SEED, case_id: F1.fingerprint } as CaseSeed;
    const s2 = { ...SEED, case_id: F2.fingerprint } as CaseSeed;
    for (const order of [
      [s2, s1],
      [s1, s2],
    ]) {
      const ids = caseIdentities(
        order.map((seed) => ({
          seed,
          fingerprints: [seed.case_id],
          opened: seed === s1 ? T(0) : T(-5),
        })),
        [P],
      );
      // The seed holding P's own id keeps it, though the other opened earlier.
      expect(ids[s1.case_id]).toEqual({
        case_id: P.case_id,
        merged_from: [],
        opened_at: P.opened_at,
        split_from: null,
      });
      expect(ids[s2.case_id]).toEqual({
        case_id: F2.fingerprint,
        merged_from: [],
        opened_at: T(-5),
        split_from: P.case_id,
      });
    }
    // Neither holds P's own id: the earliest-opened seed keeps it; the other never reuses P's id.
    const g1 = { ...SEED, case_id: "e".repeat(64) } as CaseSeed;
    const g2 = { ...SEED, case_id: "f".repeat(64) } as CaseSeed;
    const Q: PriorCase = { ...P, case_id: "9".repeat(64), seed_fingerprints: [g1.case_id, g2.case_id] };
    const ids = caseIdentities(
      [
        { seed: g2, fingerprints: [g2.case_id], opened: T(1) },
        { seed: g1, fingerprints: [g1.case_id], opened: T(2) },
      ],
      [Q],
    );
    expect(ids[g2.case_id]?.case_id).toBe(Q.case_id);
    expect(ids[g1.case_id]).toMatchObject({ case_id: g1.case_id, split_from: Q.case_id });
    const all = Object.values(ids).map((i) => i.case_id);
    expect(new Set(all).size).toBe(all.length);
  });

  it("buildCases decides identities run-wide, and one seed alone is as buildCase", () => {
    expect(buildCases([input()], STORE)).toEqual([CASE]);
  });

  it("keeps the id when a later seed joins: a merge never renames", () => {
    const first = caseIdentity(SEED, [F1.fingerprint], T(0), []);
    const later = caseIdentity(SEED, [F1.fingerprint, F2.fingerprint], T(0), [
      { case_id: first.case_id, merged_from: [], opened_at: first.opened_at, seed_fingerprints: [F1.fingerprint] },
    ]);
    expect(later.case_id).toBe(first.case_id);
  });
});

describe("phase, holds", () => {
  it("is live within two ticks, quiet only with verified coverage, blind when coverage is lost", () => {
    expect(CASE.phase).toBe("quiet");
    expect(
      buildCase(input({ coverage: { tick_ms: 3 * 3_600_000, verified: true, source_dark: false } }), STORE).phase,
    ).toBe("live");
    expect(buildCase(input({ coverage: { tick_ms: 300_000, verified: false, source_dark: false } }), STORE).phase).toBe(
      "blind",
    );
    expect(
      buildCase(input({ coverage: { tick_ms: 3 * 3_600_000, verified: true, source_dark: true } }), STORE).phase,
    ).toBe("blind");
  });

  it("says when the earliest hold on a lineage actor ends, ignoring holds on linked actors", () => {
    const lineage = actor("cred-2")?.actor_id as Actor["actor_id"];
    const linked = actor("user-9")?.actor_id as Actor["actor_id"];
    const c = buildCase(
      input({
        holds: [
          { actor_id: lineage, expires_at: T(600) },
          { actor_id: lineage, expires_at: T(300) },
          { actor_id: linked, expires_at: T(100) },
        ],
      }),
      STORE,
    );
    expect(c.holds_expire_at).toBe(T(300));
    expect(CASE.holds_expire_at).toBeNull();
  });
});

describe("shared names (differential with the console's view model)", () => {
  it("uses the same closed values the console reads", () => {
    expect([...CASE_STATUSES]).toEqual([...Console.CASE_STATUSES]);
    expect([...CASE_PHASES]).toEqual([...Console.CASE_PHASES]);
    expect([...CONFIDENCE_LEVELS]).toEqual([...Console.CONFIDENCE_LEVELS]);
    expect([...ACTOR_KINDS]).toEqual([...Console.ACTOR_KINDS]);
    expect([...ACTOR_ENTRIES]).toEqual([...Console.ACTOR_ENTRIES]);
    expect([...ACTOR_ROLES]).toEqual([...Console.ACTOR_ROLES]);
  });

  it("gives every case a 64-hex id, the form the response plan reads", () => {
    expect(CASE.case_id).toMatch(/^[0-9a-f]{64}$/);
    expect(Console.Case.shape.case_id.safeParse(CASE.case_id).success).toBe(true);
  });
});

describe("headlineOf", () => {
  const origin = CASE.actors.find((a) => a.kind === "principal" && a.role_in_case === "origin") as Actor;
  const posture = (n: number, sev: Finding["severity"]["assigned"], at: string, title: string): Finding => ({
    ...fnd(n, "V-009", [], at),
    title,
    severity: { floor: "info", ceiling: "critical", assigned: sev, reasons: [] },
    resources: [{ handle: `res-${n}`, type: "AWS::IAM::Role", asset_class: "identity" }],
  });
  const A = posture(11, "medium", T(0), "Role trusts an account outside the organization");
  const B = posture(12, "high", T(5), "Role trust policy changed");
  const C = posture(13, "high", T(1), "Role can be assumed by anyone");

  it("names the case after its most severe seed finding, then the first seen, whatever order they come in", () => {
    expect(headFinding([A, B, C])?.title).toBe(C.title);
    expect(headFinding([B, A])?.title).toBe(B.title);
    expect(headFinding([])).toBeUndefined();
  });

  it("breaks a tie on severity by the first seen even where the id order says otherwise, then by the lower id", () => {
    const [lo, hi] = [posture(21, "high", T(9), "x"), posture(22, "high", T(9), "y")].sort((a, b) =>
      a.finding_id < b.finding_id ? -1 : 1,
    ) as [Finding, Finding];
    const earlierHi = { ...hi, first_seen: T(1) };
    expect(headFinding([lo, earlierHi])?.finding_id).toBe(hi.finding_id);
    expect(headFinding([earlierHi, lo])?.finding_id).toBe(hi.finding_id);
    expect(headFinding([hi, lo])?.finding_id).toBe(lo.finding_id);
    expect(headFinding([lo, hi])?.finding_id).toBe(lo.finding_id);
  });

  it("takes the account from the origin's call, else from the finding the case is named after", () => {
    const other = { ...A, account: "210987654321" };
    expect(caseAccount(ACCOUNT, [other, C])).toBe(ACCOUNT);
    expect(caseAccount(undefined, [other, C])).toBe(C.account);
    expect(caseAccount(undefined, [C, other])).toBe(C.account);
    expect(caseAccount(undefined, [])).toBe("");
  });

  it("puts the seed finding's title before the principal who did it", () => {
    expect(headlineOf("unclassified", origin, [A], ACCOUNT)).toEqual({
      id: "headline.finding",
      slots: { title: A.title, subject: origin.value, account: ACCOUNT },
    });
  });

  // A finding carried on the board keeps the display handle of the run that made it; this run's table may not hold
  // it, or may hold it for something else. A headline names only a principal this run built from its own records.
  it("with no principal behind it, says what the finding is and the account, never the thing's carried handle", () => {
    expect(headlineOf("unclassified", undefined, [A, C], ACCOUNT)).toEqual({
      id: "headline.finding_only",
      slots: { title: C.title, account: ACCOUNT },
    });
  });

  it("keeps a code pattern's own headline, and drops the subject when no principal stands behind it", () => {
    expect(headlineOf("credential_theft_chain", origin, [A], ACCOUNT)).toEqual({
      id: "headline.credential_theft_chain",
      slots: { subject: origin.value, account: ACCOUNT },
    });
    expect(headlineOf("cover_tracks", undefined, [A], ACCOUNT)).toEqual({
      id: "headline.no_subject",
      slots: { case: "cover_tracks", account: ACCOUNT },
    });
  });

  it("keeps the bare-subject headline when the title cannot be carried, and names no carried handle", () => {
    const odd = { ...A, title: "Changed {x}" };
    expect(headlineOf("unclassified", origin, [odd], ACCOUNT)).toEqual({
      id: "headline.unclassified",
      slots: { subject: origin.value, account: ACCOUNT },
    });
    expect(headlineOf("unclassified", origin, [], ACCOUNT).id).toBe("headline.unclassified");
    for (const findings of [[odd], [], [{ ...A, resources: [] }]]) {
      const ref = headlineOf("unclassified", undefined, findings, ACCOUNT);
      expect(Object.values(ref.slots)).not.toContain("res-11");
      expect(ref.id === "headline.no_subject" || ref.id === "headline.finding_only").toBe(true);
    }
  });

  it("renders every headline it writes", () => {
    for (const ref of [
      headlineOf("unclassified", origin, [A], ACCOUNT),
      headlineOf("unclassified", undefined, [A], ACCOUNT),
    ]) {
      const text = renderSentence(ref.id, ref.slots)
        .map((p) => ("text" in p ? p.text : `‹${p.ref}›`))
        .join("");
      expect(text.startsWith(A.title)).toBe(true);
      expect(text.endsWith(`(${ACCOUNT})`)).toBe(true);
    }
    for (const ref of [
      headlineOf("cover_tracks", undefined, [A], ACCOUNT),
      headlineOf("unclassified", undefined, [], ACCOUNT),
    ]) {
      const text = renderSentence(ref.id, ref.slots)
        .map((p) => ("text" in p ? p.text : `‹${p.ref}›`))
        .join("");
      expect(text).not.toContain("‹");
    }
  });
});

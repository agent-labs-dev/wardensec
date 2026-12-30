import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { SimulatePrincipalPolicyCommand } from "@aws-sdk/client-iam";
import { describe, expect, it, vi } from "vitest";
import { readSnapshot, say } from "../../console/model/cases.js";
import { type ExactTarget, parseCaseForDefend } from "../../defend/case-input.js";
import { actorIdOf } from "../../intel/actor.js";
import { applyJewelReach, buildCaseSeeds, type CaseSeed } from "../../intel/cases.js";
import { casePhase } from "../../intel/coverage-phase.js";
import { type CasePlanRequest, NOT_SUGGESTED_REASONS } from "../../intel/planreq.js";
import { buildEvidenceStore, type EvidenceStore, type EvidenceStoreInput } from "../../intel/store.js";
import { ACCOUNT, event, evidence, finding, RUN_ID } from "../../model/__fixtures__/samples.js";
import { SweepState } from "../../model/blast-sweep.js";
import { CASE_CHANGE_MAX, CaseIndex, type CaseIndexEntry } from "../../model/case-index.js";
import type { EventRecord } from "../../model/event.js";
import { type EvidenceRecord, eidFor } from "../../model/evidence.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../model/finding.js";
import { stateKeys } from "../../model/index.js";
import { GLOBAL_REGION, type KeyedHash } from "../../model/primitives.js";
import { RunContain } from "../../model/run-contain.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { normaliseCloudTrailRecord } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { caseNoticeFacts, caseNoticeText } from "../../notify/case-notice.js";
import { BUCKET, fakeBucket, INSTANCE as STATE_INSTANCE, silentLog } from "../../state/__fixtures__/fakes.js";
import { canonicalJson } from "../../state/chain.js";
import { bootstrapBaseline, watchingSinceOf } from "../../state/manifest.js";
import { StateStore } from "../../state/s3.js";
import { inputOf } from "../../verifier/inputs.js";
import { readTarget } from "../../verifier/parse.js";
import { keyTarget, roleTarget, userTarget } from "../../verifier/testing/case-input.js";
import { makeOfflineEstate, simulatedPrincipals } from "../__fixtures__/estate.js";
import { attackedEstate, LIVE_INSTANCE, liveRun } from "../__fixtures__/live-runs.js";
import { STEP_NAMES } from "../budgets.js";
import { withHistory } from "../case-history.js";
import { arnIndexOf, exactTargetsOf, protectedArnsOf } from "../case-targets.js";
import { type Composition, compositionOf } from "../composition.js";
import { caseIndexOf, consoleCaseOf, namedDark, needsOf, nowHeadline } from "../live-snapshot.js";
import {
  CASE_PLAN_KIND,
  type CaseRecord,
  type CasesInput,
  casePlanProposal,
  coverageSourcesOf,
  decideCases,
  evidencePlacesOf,
  priorCasesOf,
  writeCasePlans,
} from "./cases.js";
import { casesOf, runSeeds, watchingOf } from "./common.js";
import { runPhaseA } from "./investigate.js";
import { STEP_REGISTRY } from "./registry.js";

// the cases step is code. Right after the seal's investigation and before render it builds the case
// records, their status, severity and phase (Blinded when a covering source went dark), the CasePlanRequest written
// under proposals/defend/, and the notices sends. No model is called.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (c: string): KeyedHash => c.repeat(32) as KeyedHash;
const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + min * 60_000).toISOString();
const REGION = "us-east-1";
// The could-not-check lines about a log source; a case also lists its unchecked reach and reads there.
const trailLines = <T>(lines: readonly T[]): T[] => lines.filter((l) => JSON.stringify(l).includes("trail"));

const U7 = h("1");
const U8 = h("2");
const RS = h("4");
const K7 = h("5");
const K8 = h("6");
const K_S = h("7");
const R_OPS = h("a");

function ev(n: number, min: number, over: Partial<EventRecord>, principal: Partial<EventRecord["principal"]>) {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      time: T(min),
      region: REGION,
      request: {},
      response_ref: undefined,
      resources: [],
      src: { ip_class: "tor_exit", ip_h: h("9") },
      ...over,
      principal: { ...base.principal, ...principal },
    }),
  ) as EventRecord;
}
const as7 = { arn_h: U7, handle: "user-7", access_key_h: K7 };
const as8 = { arn_h: U8, handle: "user-8", access_key_h: K8 };
const asOps = {
  arn_h: RS,
  handle: "user-10",
  type: "AssumedRole" as const,
  access_key_h: K_S,
  session_issuer_h: R_OPS,
  session_issuer_type: "Role" as const,
};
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
  use8: ev(2, 5, { event_name: "ListUsers", read_only: true }, as8),
  assume: ev(
    3,
    10,
    { event_source: "sts.amazonaws.com", event_name: "AssumeRole", response_ref: { access_key_h: K_S } },
    as8,
  ),
  cut: ev(4, 180, { event_source: "guardduty.amazonaws.com", event_name: "DeleteDetector" }, asOps),
};
const STOP = ev(5, 120, { event_source: "cloudtrail.amazonaws.com", event_name: "StopLogging" }, asOps);
const START = ev(6, 150, { event_source: "cloudtrail.amazonaws.com", event_name: "StartLogging" }, asOps);

function fnd(n: number, rule: string, tids: string[], at: string, facts: Finding["facts"] = {}): Finding {
  const fingerprint = fingerprintFor(rule as Finding["rule_id"], 1, [`cs9-${n}`]);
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
const FINDINGS = [
  fnd(1, "V-004", [E.mint.tid], T(0)),
  fnd(2, "V-024", [E.assume.tid, E.cut.tid], T(180), { check: "ALERT_CUT_EVENT" }),
];
const RECEIPT = {
  collector: "cloudtrail-events",
  account: ACCOUNT,
  region: REGION,
  status: "OK",
  pages: 1,
  next_token_exhausted: true,
  items: 4,
  bytes: 100,
  api_calls: 1,
  duration_ms: 10,
  errors: [],
  controls: [],
  expected_actions_denied: [],
};
function storeOf(
  events: EventRecord[],
  receipts: unknown[] = [RECEIPT],
  records: EvidenceRecord[] = [],
  at: string = T(200),
  event_families?: unknown[],
  activity: unknown[] = [
    { account: ACCOUNT, region: REGION, read_from: T(-48 * 60), read_events: true, swept_keys_h: [] },
  ],
): EvidenceStore {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: at,
    horizon: T(190),
    evidence: records,
    events,
    findings: FINDINGS,
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: {
      receipts,
      controls: [],
      regions_by_account: { [ACCOUNT]: [REGION] },
      clusters: [],
      activity,
      ...(event_families === undefined ? {} : { event_families }),
    },
  } as EvidenceStoreInput);
}

const OPS = roleTarget("ops", ACCOUNT);
const EXACT: Record<string, ExactTarget> = {
  [actorIdOf("principal", U7)]: { kind: "iam.user", target: userTarget("seven", ACCOUNT) },
  [actorIdOf("principal", U8)]: { kind: "iam.user", target: userTarget("eight", ACCOUNT) },
  [actorIdOf("principal", RS)]: { kind: "iam.role", target: OPS },
  [actorIdOf("access_key", K8)]: { kind: "iam.access_key", target: keyTarget("eight", "k8", ACCOUNT) },
  [actorIdOf("session", K_S)]: { kind: "sts.session", issuer: OPS },
};

function input(events: EventRecord[], over: Partial<CasesInput> = {}): CasesInput {
  const store = storeOf(events);
  const seeds = buildCaseSeeds(store, []);
  const inv = runPhaseA({ store, seeds, now: () => 0 });
  return {
    store,
    seeds: seeds.cases,
    investigations: inv.cases,
    prior: [],
    decisions: [],
    sources: coverageSourcesOf(store, T(-60)),
    tick_ms: 15 * 60_000,
    exact: EXACT,
    protected_arns: [],
    ...over,
  };
}
const BASE = Object.values(E);

describe("decideCases: code cases before render", () => {
  const out = decideCases(input(BASE));
  const one = out.cases[0];

  it("builds the case, its status, severity and phase from code", () => {
    expect(out.cases).toHaveLength(1);
    expect(one?.case.status).toBe("active_attack");
    expect(one?.status.basis).toBe("signal");
    expect(one?.case.severity).toBe("critical");
    expect(one?.case.phase).toBe("live");
    expect(one?.case.case_id).toMatch(/^[0-9a-f]{64}$/);
    expect(one?.case_sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("builds the plan request in the same step, on the lineage, before any model", () => {
    const r = one?.plan_request;
    expect(r?.urgency).toBe("active_attack");
    expect(r?.case_id).toBe(one?.case.case_id);
    expect(r?.case_sha256).toBe(one?.case_sha256);
    expect(r?.requests.map((x) => x.action)).toContain("aws.iam.access_key.deactivate");
    expect(r?.requests.length).toBeGreaterThan(0);
  });

  it("hands an Under attack notice to the notice step", () => {
    expect(out.notices).toEqual([
      expect.objectContaining({ case_id: one?.case.case_id, kind: "under_attack", severity: "critical" }),
    ]);
    // The state began with the alert cut, the attack signal that made the case active on its own.
    expect(out.notices[0]?.since).toBe(E.cut.time);
    expect(one?.active_since).toBe(E.cut.time);
    expect(one?.episodes?.onset).toEqual({ at: E.cut.time, event: E.cut.tid });
  });

  it("recovers the qualifying event when a continuing attack previously had no dated onset", () => {
    if (one === undefined) throw new Error("expected case");
    const prior = one.case;
    const row = {
      ...prior,
      merged_from: [...prior.merged_from],
      seed_fingerprints: [...prior.seed_fingerprints],
      case_sha256: one.case_sha256,
    };
    const checked = decideCases(input(BASE, { prior: [prior], verdicts: [{ prior, entry: row }] }));
    expect(checked.cases[0]?.episodes?.onset).toEqual({ at: E.cut.time, event: E.cut.tid });
  });

  it("keeps an uninterrupted onset when a disposition covers only the beginning of the attack", () => {
    if (!one?.episodes?.onset) throw new Error("expected attack");
    const row = caseIndexOf(RUN_ID, T(190), out).cases[0];
    if (!row) throw new Error("missing prior");
    const entry = { ...row, updated_at: T(190) };
    const decisions = [
      {
        case_id: entry.case_id,
        kind: "close" as const,
        through: one.episodes.onset.at,
        effective_at_ms: Date.parse(T(195)),
      },
    ];
    const checked = decideCases(input(BASE, { prior: [entry], verdicts: [{ prior: entry, entry }], decisions }));
    expect(checked.cases[0]?.case.status).toBe("active_attack");
    expect(checked.cases[0]?.active_since).toBe(one.active_since);
    expect(checked.cases[0]?.episodes).toEqual(one.episodes);
  });

  it("applies a signed disposition to the surviving case id when today's seed has a different id", () => {
    const row = caseIndexOf(RUN_ID, T(190), out).cases[0];
    if (!row) throw new Error("missing prior");
    const entry = { ...row, case_id: "b".repeat(64) };
    const decision = {
      case_id: entry.case_id,
      kind: "close" as const,
      through: T(190),
      effective_at_ms: Date.parse(T(195)),
    };
    const replay = (case_id: string) =>
      decideCases(
        input(BASE, {
          prior: [entry],
          verdicts: [{ prior: entry, entry }],
          decisions: [{ ...decision, case_id }],
        }),
      ).cases[0];
    expect(replay(entry.case_id)?.case).toMatchObject({ case_id: entry.case_id, status: "closed" });
    expect(replay(row.case_id)?.case).toMatchObject({ case_id: entry.case_id, status: "active_attack" });
  });

  it("keeps title and merge causes and discloses trimmed history on the next read", () => {
    const i = input(BASE);
    const observed = withHistory(out, i, () => undefined);
    const first = caseIndexOf(RUN_ID, i.store.aws_now, observed).cases[0];
    if (!first || !one) throw new Error("expected case");
    const absorbed = "b".repeat(64);
    const changes = Array.from({ length: CASE_CHANGE_MAX }, (_, n) => ({
      kind: "phase" as const,
      from: "live" as const,
      to: "quiet" as const,
      basis: "quiet" as const,
      at: T(n),
      case_id: absorbed,
    }));
    const other = { ...first, case_id: absorbed, history: { changes } };
    const previous = {
      ...first,
      history: { ...first.history, changes: first.history?.changes ?? [], title_sha256: "e".repeat(64) },
    };
    const priors = (rows: CaseIndexEntry[]) => rows.map((entry) => ({ entry, prior: entry }));
    const merged = { ...out, cases: [{ ...one, case: { ...one.case, merged_from: [absorbed] } }] };
    const run = withHistory(merged, { ...i, verdicts: priors([previous, other]) }, () => undefined);
    const row = caseIndexOf(RUN_ID, i.store.aws_now, run).cases[0];
    if (!row?.history) throw new Error("missing merged history");
    expect(row.history).toMatchObject({ trimmed: true });
    expect(row.history.changes).toHaveLength(CASE_CHANGE_MAX);
    expect(row.history.changes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ kind: "title" }),
        expect.objectContaining({ kind: "merge", absorbed, overlap: first.seed_fingerprints[0] }),
      ]),
    );
    const again = withHistory(merged, { ...i, verdicts: priors([row]) }, () => undefined);
    expect(again.cases[0]?.history).toEqual(row.history);
    const freshSeed = first.seed_fingerprints.find((fp) => fp !== first.case_id);
    if (!freshSeed) throw new Error("missing seed");
    const redirected = { ...out, cases: [{ ...one, case: { ...one.case, merged_from: [freshSeed] } }] };
    const firstMerge = withHistory(redirected, { ...i, verdicts: priors([first]) }, () => undefined);
    expect(firstMerge.cases[0]?.history?.changes.at(-1)).toMatchObject({
      kind: "merge",
      absorbed: freshSeed,
      overlap: freshSeed,
    });
    const partial = { ...other, history: { changes: [], trimmed: true as const } };
    const fromPartial = withHistory(merged, { ...i, verdicts: priors([first, partial]) }, () => undefined);
    expect(fromPartial.cases[0]?.history?.trimmed).toBe(true);
  });

  it("is the same whatever order the investigations arrive in", () => {
    const i = input(BASE);
    expect(decideCases({ ...i, investigations: [...i.investigations].reverse() })).toEqual(decideCases(i));
  });

  it("asks for no target without an exact one: the request lists why instead", () => {
    const bare = decideCases(input(BASE, { exact: {} })).cases[0]?.plan_request;
    expect(bare?.requests).toEqual([]);
    expect(
      bare?.not_suggested.every((n) => n.reason === "no_exact_target" || n.reason === "key_not_minted_or_active"),
    ).toBe(true);
  });
});

describe("the Blinded phase", () => {
  it("darkens the trail from a lineage StopLogging and marks the case blind, mailed first", () => {
    const i = input([...BASE, STOP]);
    expect(i.sources).toEqual([
      expect.objectContaining({
        id: `trail:${ACCOUNT}:${REGION}`,
        dark: [{ from: STOP.time, to: null }],
      }),
    ]);
    const out = decideCases(i);
    expect(out.cases[0]?.case.phase).toBe("blind");
    expect(out.cases[0]?.phase.dark).toEqual([`trail:${ACCOUNT}:${REGION}`]);
    expect(out.notices.map((n) => n.kind)).toEqual(["blinded", "under_attack"]);
    expect(out.notices[0]?.dark).toEqual([`trail:${ACCOUNT}:${REGION}`]);
    expect(out.notices[0]?.since).toBe(STOP.time);
  });

  it("closes the dark window at the next StartLogging", () => {
    const i = input([...BASE, STOP, START]);
    expect(i.sources[0]?.dark).toEqual([{ from: STOP.time, to: START.time }]);
    expect(decideCases(i).notices.map((n) => n.kind)).toEqual(["under_attack"]);
  });

  it("counts a failed read as nothing read, never as a source that went dark", () => {
    const store = storeOf(BASE, [{ ...RECEIPT, status: "FAILED", reason: "Throttled", next_token_exhausted: false }]);
    const [s] = coverageSourcesOf(store, T(-60));
    expect(s?.dark).toEqual([]);
    // It vouches for nothing: read through no later than the window's start, so the case is never quiet on it.
    expect(s?.read_through).toBe(T(-60));
  });

  it("reads a capped read from the point it reached, not as dark", () => {
    const capped = { ...RECEIPT, status: "PARTIAL", reason: "Throttled", next_token_exhausted: false };
    const [s] = coverageSourcesOf(storeOf(BASE, [{ ...capped, reached_from: T(-30) }]), T(-60));
    expect(s).toMatchObject({ dark: [], read_from: T(-30), read_through: T(190) });
    // Capped with no point reached: it vouches for nothing.
    expect(coverageSourcesOf(storeOf(BASE, [capped]), T(-60))[0]).toMatchObject({ dark: [], read_through: T(-60) });
  });

  it("never darkens on a trail change proven to be the deployer's", () => {
    const iac = { ...STOP, deployer_via: "iac" } as EventRecord;
    expect(coverageSourcesOf(storeOf([...BASE, iac]), T(-60))[0]?.dark).toEqual([]);
  });
});

/** The account's trail as its own status read says it stood at `observed`. */
function trail(
  observed: string,
  o: {
    logging: boolean;
    stopped?: string;
    started?: string;
    multi?: boolean;
    home?: string;
    name?: string;
    org?: string;
    key?: KeyedHash;
    /** What its event selectors record, as GetEventSelectors read them; "unread" when they were not. */
    records?: "management" | "data" | "unread" | Record<string, unknown>;
  },
): EvidenceRecord {
  const base = evidence();
  const owner = o.org ?? ACCOUNT;
  const id = `arn:aws:cloudtrail:${o.home ?? REGION}:${owner}:trail/${o.name ?? "main"}`;
  const records = o.records ?? "management";
  const selectors =
    typeof records === "object"
      ? records
      : {
          management: { EventSelectors: [{ ReadWriteType: "All", IncludeManagementEvents: true }] },
          data: {
            AdvancedEventSelectors: [
              {
                FieldSelectors: [
                  { Field: "eventCategory", Equals: ["Data"] },
                  { Field: "resources.type", Equals: ["AWS::S3::Object"] },
                ],
              },
            ],
          },
          unread: {},
        }[records];
  return {
    ...base,
    eid: eidFor("cloudtrail.trail", owner, REGION, id),
    kind: "cloudtrail.trail",
    source: { ...base.source, account: owner, api: "cloudtrail:DescribeTrails", region: REGION, request: {} },
    resource: { type: "AWS::CloudTrail::Trail", stable_id_h: o.key ?? h("c"), handle: "res-9" },
    observed_at: observed,
    material: {
      IsMultiRegionTrail: o.multi ?? true,
      IsOrganizationTrail: o.org !== undefined,
      HomeRegion: o.home ?? REGION,
      Status: { IsLogging: o.logging, ...(o.stopped === undefined ? {} : { TimeLoggingStopped: o.stopped }) },
      ...selectors,
    },
    volatile: o.started === undefined ? {} : { Status: { StartLoggingTime: o.started } },
    untrusted: {},
    fingerprints: {},
    asset_class: "audit_log",
  };
}

describe("dark only after the watch began", () => {
  const blinded = (i: CasesInput) => decideCases(i).notices.filter((n) => n.kind === "blinded");

  it("a day-0 install: the first run's history read raises no Blinded, whatever stops it holds", () => {
    // The first run reads history up to its own end: a trail stop inside it happened before Warden watched.
    const watching = T(190);
    const logging = trail(T(185), { logging: true });
    for (const records of [[logging], []]) {
      const store = storeOf([...BASE, STOP], [RECEIPT], records);
      const sources = coverageSourcesOf(store, T(-60), watching);
      expect(sources[0]?.dark).toEqual([]);
      const i = { ...input([...BASE, STOP]), sources };
      expect(blinded(i)).toEqual([]);
      expect(decideCases(i).cases.map((c) => c.case.phase)).not.toContain("blind");
    }
  });

  it("a day-0 install whose reads were capped raises no Blinded", () => {
    const capped = { ...RECEIPT, status: "PARTIAL", reason: "Throttled", next_token_exhausted: false };
    const store = storeOf(BASE, [capped], [trail(T(185), { logging: true })]);
    const i = { ...input(BASE), sources: coverageSourcesOf(store, T(-60), T(190)) };
    expect(i.sources[0]?.dark).toEqual([]);
    expect(blinded(i)).toEqual([]);
  });

  it("a real stop: events after the watch began, then none, the trail's status off: dark from the stop", () => {
    const off = trail(T(185), { logging: false, stopped: STOP.time });
    const store = storeOf([...BASE, STOP], [RECEIPT], [off]);
    const sources = coverageSourcesOf(store, T(-60), T(60));
    expect(sources[0]?.dark).toEqual([{ from: STOP.time, to: null }]);
    const notices = blinded({ ...input([...BASE, STOP]), sources });
    expect(notices.map((n) => n.since)).toEqual([STOP.time]);
  });

  it("a case with no actor is judged by the sources over its own findings, and is never blind", () => {
    const base = input([...BASE, STOP]);
    // The actors' calls are gone from the store: only the findings, their account and region, are left to judge.
    const bare = (receipt: unknown, records: EvidenceRecord[] = []) => {
      const store = storeOf([], [receipt], records);
      const out = decideCases({ ...base, store, sources: coverageSourcesOf(store, T(-60), T(60)) });
      expect(out.cases.length).toBeGreaterThan(0);
      return out;
    };
    expect(bare(RECEIPT).cases.map((c) => c.phase)).toEqual(
      bare(RECEIPT).cases.map(() => ({ phase: "quiet", dark: [] })),
    );
    // The region's trail is off since a stop: with no actor to vouch for, not blind and no Blinded notice; the source
    // is named as not read in full.
    const off = bare(RECEIPT, [trail(T(185), { logging: false, stopped: STOP.time })]);
    expect(off.cases.map((c) => c.phase.phase)).not.toContain("blind");
    expect(off.cases.map((c) => c.phase.unread)).toContainEqual([`trail:${ACCOUNT}:${REGION}`]);
    expect(off.notices.filter((n) => n.kind === "blinded")).toEqual([]);
    // A capped read that reached back only past the findings: named, not blind.
    const capped = bare({ ...RECEIPT, status: "PARTIAL", reason: "BudgetExhausted", reached_from: T(185) });
    expect(capped.cases.map((c) => c.phase.phase)).not.toContain("blind");
    expect(capped.cases.map((c) => c.phase.unread)).toContainEqual([`trail:${ACCOUNT}:${REGION}`]);
    // A read of nothing to the read's end: named, not blind.
    const none = bare({ ...RECEIPT, status: "FAILED", reason: "AccessDenied" });
    expect(none.cases.map((c) => c.phase.phase)).not.toContain("blind");
    expect(none.cases.map((c) => c.phase.unread)).toContainEqual([`trail:${ACCOUNT}:${REGION}`]);
  });

  it("places a case's own evidence at its findings' regions and at every call they cite, by the call's account", () => {
    const OTHER = "999988887777";
    const store = storeOf([{ ...E.mint, account: OTHER }]);
    const at = (f: Partial<Finding>) =>
      evidencePlacesOf([{ ...fnd(9, "V-004", [E.mint.tid], T(0)), ...f }], store).map(
        (p) => `${p.account}:${p.region}`,
      );
    expect(at({ region: "eu-west-1" }).sort()).toEqual([`${ACCOUNT}:eu-west-1`, `${OTHER}:${E.mint.region}`].sort());
    expect(at({ region: "global", evidence: [] })).toEqual([`${ACCOUNT}:${GLOBAL_REGION}`]);
    // Nothing to place it by: no place at all, never a guessed region.
    expect(at({ region: undefined, evidence: [] })).toEqual([]);
    // Each place spans its findings' first sighting to their last.
    const spans = evidencePlacesOf(
      [
        { ...fnd(9, "V-004", [], T(0)), region: "eu-west-1", first_seen: T(20), last_seen: T(40) },
        { ...fnd(10, "V-004", [], T(0)), region: "eu-west-1", first_seen: T(10), last_seen: T(30) },
      ],
      store,
    );
    expect(spans).toEqual([{ account: ACCOUNT, region: "eu-west-1", first_seen: T(10), last_seen: T(40) }]);
  });

  it("a stop answered by a covering trail's later logging read is dark only until that read", () => {
    // Stops are matched per account: the read cannot tell a restart from another trail that kept logging.
    const store = storeOf([...BASE, STOP], [RECEIPT], [trail(T(185), { logging: true })]);
    expect(coverageSourcesOf(store, T(-60), T(60))[0]?.dark).toEqual([{ from: STOP.time, to: T(185) }]);
  });

  it("a status read older than the stop does not speak to it", () => {
    const store = storeOf([...BASE, STOP], [RECEIPT], [trail(T(100), { logging: true })]);
    expect(coverageSourcesOf(store, T(-60), T(60))[0]?.dark).toEqual([{ from: STOP.time, to: null }]);
  });

  it("a trail off since before the watch is dark from the watch's start, never earlier", () => {
    const off = trail(T(185), { logging: false, stopped: T(-30) });
    const store = storeOf(BASE, [RECEIPT], [off]);
    expect(coverageSourcesOf(store, T(-60), T(60))[0]?.dark).toEqual([{ from: T(60), to: null }]);
    // With no watch start known, the trail's own stop time, still never before the read began.
    expect(coverageSourcesOf(store, T(-60))[0]?.dark).toEqual([{ from: T(-30), to: null }]);
  });

  it("a logging trail homed in another region, not multi-region, does not cover this one", () => {
    const elsewhere = trail(T(185), { logging: true, multi: false, home: "eu-west-1", name: "eu" });
    const off = trail(T(185), { logging: false, multi: false, stopped: T(100) });
    expect(coverageSourcesOf(storeOf(BASE, [RECEIPT], [elsewhere, off]), T(-60), T(60))[0]?.dark).toEqual([
      { from: T(100), to: null },
    ]);
    // No read trail covers the region at all: the status says nothing, so nothing is dark.
    expect(coverageSourcesOf(storeOf(BASE, [RECEIPT], [elsewhere]), T(-60), T(60))[0]?.dark).toEqual([]);
  });

  it("takes a run as the install's first only from an empty ledger, on either profile's chain", () => {
    const at = (heads: string, fullHead?: null | object) =>
      watchingOf(
        { heads: { status: heads }, fullHead, baseline: bootstrapBaseline() } as unknown as Composition,
        fullHead === undefined ? "full" : "log",
        T(190),
      );
    expect(at("BOOTSTRAP")).toBe(T(190));
    expect(at("BOOTSTRAP", null)).toBe(T(190));
    // A ledger that holds records with no readable baseline: unknown.
    expect(at("MISMATCH")).toBeNull();
    // An hourly chain begun after the full one, with nothing recorded and no ledger read: its own first read end.
    expect(at("BOOTSTRAP", { run_id: RUN_ID })).toBe(T(190));
  });

  it("vouches only for an OK read or a capped one from where it reached", () => {
    const at = (r: object) => coverageSourcesOf(storeOf(BASE, [{ ...RECEIPT, ...r }]), T(-60))[0]?.read_through;
    expect(at({ status: "SUSPECT_ZERO", reason: "ControlFailed" })).toBe(T(-60));
    expect(at({ status: "PARTIAL", reason: "PaginationIncomplete", next_token_exhausted: false })).toBe(T(-60));
    expect(at({ status: "PARTIAL", reason: "Throttled", reached_from: T(30) })).toBe(T(190));
    expect(at({})).toBe(T(190));
  });

  it("an administrator's stop after the watch began is dark from the stop; a start 90 s later closes it", () => {
    const store = storeOf([...BASE, STOP], [RECEIPT]);
    expect(coverageSourcesOf(store, T(-60), T(60))[0]?.dark).toEqual([{ from: STOP.time, to: null }]);
    const quick = ev(7, 121.5, { event_source: "cloudtrail.amazonaws.com", event_name: "StartLogging" }, asOps);
    const sources = coverageSourcesOf(storeOf([...BASE, STOP, quick], [RECEIPT]), T(-60), T(60));
    expect(sources[0]?.dark).toEqual([{ from: STOP.time, to: quick.time }]);
    // The actors were seen after the window: answered, not blind.
    const i = { ...input([...BASE, STOP, quick]), sources };
    expect(decideCases(i).cases.map((c) => c.case.phase)).not.toContain("blind");
  });

  it("a deleted trail, with no status left to read, is dark from the delete", () => {
    const gone = ev(8, 130, { event_source: "cloudtrail.amazonaws.com", event_name: "DeleteTrail" }, asOps);
    expect(coverageSourcesOf(storeOf([...BASE, gone], [RECEIPT]), T(-60), T(60))[0]?.dark).toEqual([
      { from: gone.time, to: null },
    ]);
  });

  it("a logging read taken before the stop does not answer it", () => {
    const before = trail(T(100), { logging: true, name: "a" });
    const offAfter = trail(T(185), { logging: false, multi: false, name: "b" });
    const store = storeOf([...BASE, STOP], [RECEIPT], [before, offAfter]);
    expect(coverageSourcesOf(store, T(-60), T(60))[0]?.dark).toEqual([{ from: STOP.time, to: null }]);
  });

  it("an off status read before a later StartLogging is answered by it", () => {
    const off = trail(T(130), { logging: false, stopped: STOP.time });
    // The start names the trail, as every StartLogging does.
    const start = { ...START, request: { trail_h: h("c") } } as EventRecord;
    const store = storeOf([...BASE, STOP, start], [RECEIPT], [off]);
    expect(coverageSourcesOf(store, T(-60), T(60))[0]?.dark).toEqual([{ from: STOP.time, to: START.time }]);
  });

  it("an off status names the trail's own stop time, even one older than the read window", () => {
    const off = trail(T(185), { logging: false, stopped: T(-120) });
    expect(coverageSourcesOf(storeOf(BASE, [RECEIPT], [off]), T(-60), T(-200))[0]?.dark).toEqual([
      { from: T(-120), to: null },
    ]);
  });

  it("the status-off branch alone: no stop event, the covering trail off since its own stop", () => {
    const off = trail(T(185), { logging: false, stopped: T(100) });
    expect(coverageSourcesOf(storeOf(BASE, [RECEIPT], [off]), T(-60), T(60))[0]?.dark).toEqual([
      { from: T(100), to: null },
    ]);
    expect(
      coverageSourcesOf(storeOf(BASE, [RECEIPT], [trail(T(185), { logging: true })]), T(-60), T(60))[0]?.dark,
    ).toEqual([]);
  });

  it("a watch start later than the read (before the first signature): no stop it read darkens anything", () => {
    expect(coverageSourcesOf(storeOf([...BASE, STOP], [RECEIPT]), T(-60), T(500))[0]?.dark).toEqual([]);
    const logging = storeOf([...BASE, STOP], [RECEIPT], [trail(T(185), { logging: true })]);
    expect(coverageSourcesOf(logging, T(-60), T(191))[0]?.dark).toEqual([]);
    // A trail whose status still reads off is dark from the watch start, never from its stop.
    const off = storeOf([...BASE, STOP], [RECEIPT], [trail(T(185), { logging: false, stopped: T(120) })]);
    expect(coverageSourcesOf(off, T(-60), T(191))[0]?.dark).toEqual([{ from: T(191), to: null }]);
  });

  it("before the first signature nothing is dark, and a trail still off is dark from genesis once it is known", () => {
    const off = storeOf([...BASE, STOP], [RECEIPT], [trail(T(185), { logging: false, stopped: T(120) })]);
    const none = watchingSinceOf(bootstrapBaseline(), { first: true, leads: true }, "none", T(175)).since;
    expect(coverageSourcesOf(off, T(-60), none)[0]?.dark).toEqual([]);
    const known = watchingSinceOf(bootstrapBaseline(), { first: false, leads: true }, { at: T(180) }, T(175)).since;
    expect(coverageSourcesOf(off, T(-60), known)[0]?.dark).toEqual([{ from: T(180), to: null }]);
  });

  it("trusts an organization trail only from the organization's management account, for its members", () => {
    const MGMT = "210987654321";
    const orgTrail = trail(T(185), { logging: true, org: MGMT, name: "org" });
    const org = (management: string): EvidenceRecord[] =>
      [
        ["orgs.organization", { MasterAccountId: management }],
        ["orgs.account", { Id: ACCOUNT }],
      ].map(
        ([kind, material], n) =>
          ({
            ...evidence(),
            eid: eidFor(kind as EvidenceRecord["kind"], management, "global", `o-${n}`),
            kind: kind as EvidenceRecord["kind"],
            material: material as Record<string, unknown>,
          }) as EvidenceRecord,
      );
    const orgsOk = { ...RECEIPT, collector: "orgs", region: "global" };
    const dark = (records: EvidenceRecord[], receipts: unknown[]) =>
      coverageSourcesOf(storeOf([...BASE, STOP], receipts, records), T(-60), T(60)).find(
        (s) => s.id === `trail:${ACCOUNT}:${REGION}`,
      )?.dark;
    expect(dark([orgTrail], [RECEIPT])).toEqual([{ from: STOP.time, to: null }]);
    expect(dark([orgTrail, ...org("999988887777")], [RECEIPT, orgsOk])).toEqual([{ from: STOP.time, to: null }]);
    expect(dark([orgTrail, ...org(MGMT)], [RECEIPT, { ...orgsOk, status: "PARTIAL", reason: "Throttled" }])).toEqual([
      { from: STOP.time, to: null },
    ]);
    expect(dark([orgTrail, ...org(MGMT)], [RECEIPT, orgsOk])).toEqual([{ from: STOP.time, to: T(185) }]);
  });

  it("a day-0 install an hour on: a quiet case is not blind for the read's lag; a capped region is named, not Blinded", () => {
    const later = storeOf(BASE, [RECEIPT], [], T(400));
    const quiet = { ...input(BASE), store: later, sources: coverageSourcesOf(later, T(-60), T(190)) };
    const out = decideCases(quiet).cases;
    expect(out.map((c) => c.case.phase)).not.toContain("blind");
    const shownOf = (store: EvidenceStore, rs: ReturnType<typeof decideCases>["cases"]) =>
      rs.map((r) =>
        consoleCaseOf(r, {
          store,
          handles: new HandleTable({ rng: () => Math.random() }) as never,
          defend_on: false,
          plan: null,
          narrative: null,
          narrative_off: say`none`,
          dark_since: null,
        }),
      );
    // Capped: the read reached back only to a point past the actors' last call. Warden saw them; it names the read.
    const capped = { ...RECEIPT, status: "PARTIAL", reason: "BudgetExhausted", reached_from: T(185) };
    const short = storeOf(BASE, [capped], [], T(400));
    const named = decideCases({ ...input(BASE), store: short, sources: coverageSourcesOf(short, T(-60), T(190)) });
    expect(named.cases.map((c) => c.phase.phase)).not.toContain("blind");
    expect(named.cases.map((c) => c.phase.unread)).toContainEqual([`trail:${ACCOUNT}:${REGION}`]);
    expect(named.notices.filter((n) => n.kind === "blinded")).toEqual([]);
    const capShown = shownOf(short, named.cases);
    expect(capShown.map((c) => c.unread)).toContainEqual([
      { kind: "trail", name: { estate: `trail:${ACCOUNT}:${REGION}` } },
    ]);
    expect(capShown.some((c) => c.phase === "blind")).toBe(false);
    // Read nothing to the read's end: a source Warden could not read is still Blinded, named as not read, never dark.
    const failed = { ...RECEIPT, status: "PARTIAL", reason: "Throttled", next_token_exhausted: false };
    const none = storeOf(BASE, [failed], [], T(400));
    const blind = decideCases({ ...input(BASE), store: none, sources: coverageSourcesOf(none, T(-60), T(190)) });
    expect(blind.cases.map((c) => c.phase)).toContainEqual({
      phase: "blind",
      dark: [],
      unread: [`trail:${ACCOUNT}:${REGION}`],
    });
    expect(blind.notices.filter((n) => n.kind === "blinded")).toEqual([]);
    // The console case names the source as not read; Needs you and the snapshot's own line never say it went dark.
    const shown = shownOf(none, blind.cases);
    const one = shown.find((c) => c.phase === "blind");
    expect(one?.unread).toEqual([{ kind: "trail", name: { estate: `trail:${ACCOUNT}:${REGION}` } }]);
    expect(one?.dark).toBeUndefined();
    const suspected = shown.map((c) => ({ ...c, status: "suspected" as const }));
    const why = needsOf(suspected).map((n) => JSON.stringify(n.why));
    expect(why.join(" ")).toContain("did not read in full");
    expect(why.join(" ")).not.toContain("went dark");
    expect(namedDark(shown)).toBe(false);
    expect(JSON.stringify(nowHeadline("blinded", shown.length, false))).toContain("not read in full");
    expect(JSON.stringify(nowHeadline("blinded", shown.length, true))).toContain("went dark");
    const darkened = suspected.map((c) => ({
      ...c,
      dark: [{ kind: "trail" as const, name: { estate: "t" }, from: T(1), by_case_actor: false, fallback: null }],
    }));
    expect(namedDark(darkened)).toBe(true);
    expect(
      needsOf(darkened)
        .map((n) => JSON.stringify(n.why))
        .join(" "),
    ).toContain("went dark");
  });

  it("never names a time before the watch began", () => {
    const store = storeOf([...BASE, STOP, START], [RECEIPT]);
    // Stopped before the watch began and back after it: a gap only over the watched part, from the watch's start.
    expect(coverageSourcesOf(store, T(-60), T(130))[0]?.dark).toEqual([{ from: T(130), to: START.time }]);
    expect(coverageSourcesOf(store, T(-60), T(100))[0]?.dark).toEqual([{ from: STOP.time, to: START.time }]);
    // Stopped and started again before the watch began: nothing at all.
    expect(coverageSourcesOf(store, T(-60), T(160))[0]?.dark).toEqual([]);
  });
});

describe("the change checks judge darkness from the install's own watch start", () => {
  const EU = "eu-west-1";
  const EU_READ = { ...RECEIPT, region: EU };
  // A change check whose chain began after the full run's: it carries the watch start the full run recorded.
  const logChain = (siblingWatching: string | null) =>
    ({
      heads: { status: "BOOTSTRAP" },
      fullHead: { run_id: RUN_ID },
      siblingWatching,
      baseline: bootstrapBaseline(),
    }) as unknown as Composition;
  const watchOf = (siblingWatching: string | null) => watchingOf(logChain(siblingWatching), "log", T(190));
  const blinded = (i: CasesInput) => decideCases(i).notices.filter((n) => n.kind === "blinded");
  const shown = (i: CasesInput) =>
    decideCases(i).cases.map((r) =>
      consoleCaseOf(r, {
        store: i.store,
        handles: new HandleTable({ rng: () => Math.random() }) as never,
        defend_on: false,
        plan: null,
        narrative: null,
        narrative_off: say`none`,
        dark_since: null,
      }),
    );

  it("a change check takes the watch start the full run recorded, and with none and no ledger its own read end", () => {
    expect(watchOf(T(160))).toBe(T(160));
    expect(watchOf(null)).toBe(T(190));
  });

  it("a change check whose chain began first takes the full run's watch start once that run is chained", () => {
    const own = { ...bootstrapBaseline(), mode: "BASELINE", manifest: { watching_since: T(150) } };
    const c = { heads: { status: "OK" }, fullHead: { run_id: RUN_ID }, siblingWatching: T(160), baseline: own };
    expect(watchingOf(c as unknown as Composition, "log", T(190))).toBe(T(160));
    // No full run chained yet: the chain keeps the start it recorded.
    const alone = { ...c, fullHead: null, siblingWatching: null };
    expect(watchingOf(alone as unknown as Composition, "log", T(190))).toBe(T(150));
  });

  it("a stop and start wholly before the watch began: no dark source, no Blinded case, no notice", () => {
    const events = [...BASE, STOP, START];
    const store = storeOf(events, [RECEIPT, EU_READ], [trail(T(185), { logging: true })]);
    const i = { ...input(events), store, sources: coverageSourcesOf(store, T(-60), watchOf(T(160))) };
    expect(i.sources.map((s) => s.dark)).toEqual([[], []]);
    expect(blinded(i)).toEqual([]);
    expect(decideCases(i).cases.map((c) => c.case.phase)).not.toContain("blind");
    expect(shown(i).flatMap((c) => trailLines(c.could_not_check))).toEqual([]);
  });

  it("a stop before the watch began with no start read, the trail's status logging: not dark", () => {
    const events = [...BASE, STOP];
    const store = storeOf(events, [RECEIPT], [trail(T(185), { logging: true })]);
    expect(coverageSourcesOf(store, T(-60), watchOf(T(160)))[0]?.dark).toEqual([]);
  });

  it("a stop before the watch began still holding: dark from the watch's start, never before", () => {
    const off = trail(T(185), { logging: false, stopped: T(-30) });
    const store = storeOf(BASE, [RECEIPT], [off]);
    expect(coverageSourcesOf(store, T(-60), watchOf(T(60)))[0]?.dark).toEqual([{ from: T(60), to: null }]);
  });

  it("a stop after the watch began, no start: dark from the stop only where the stopped trail logs", () => {
    const events = [...BASE, STOP];
    const darkOf = (multi: boolean) => {
      const off = trail(T(185), { logging: false, stopped: STOP.time, multi });
      const store = storeOf(events, [RECEIPT, EU_READ], [off]);
      const sources = coverageSourcesOf(store, T(-60), watchOf(T(60)));
      return { store, sources, dark: Object.fromEntries(sources.map((s) => [s.region, s.dark])) };
    };
    // A single-region trail darkens its home region only.
    const single = darkOf(false);
    expect(single.dark).toEqual({ [REGION]: [{ from: STOP.time, to: null }], [EU]: [] });
    const i = { ...input(events), store: single.store, sources: single.sources };
    expect(decideCases(i).cases.map((c) => c.case.phase)).toContain("blind");
    expect(blinded(i).map((n) => [n.dark, n.since])).toContainEqual([[`trail:${ACCOUNT}:${REGION}`], STOP.time]);
    // Read logging before the stop, a single-region trail still darkens its home region from the stop.
    const before = storeOf(events, [RECEIPT, EU_READ], [trail(T(100), { logging: true, multi: false })]);
    expect(coverageSourcesOf(before, T(-60), watchOf(T(60))).map((s) => [s.region, s.dark])).toEqual([
      [EU, []],
      [REGION, [{ from: STOP.time, to: null }]],
    ]);
    // A multi-region trail darkens every region it logs.
    expect(darkOf(true).dark).toEqual({
      [REGION]: [{ from: STOP.time, to: null }],
      [EU]: [{ from: STOP.time, to: null }],
    });
    // A deleted trail leaves no status to say what it logged: its delete reaches every region.
    const gone = ev(8, 130, { event_source: "cloudtrail.amazonaws.com", event_name: "DeleteTrail" }, asOps);
    const left = storeOf([...BASE, gone], [RECEIPT, EU_READ], [trail(T(185), { logging: true, multi: false })]);
    expect(coverageSourcesOf(left, T(-60), watchOf(T(60))).find((s) => s.region === EU)?.dark).toEqual([
      { from: gone.time, to: null },
    ]);
    // With no status read to say which trail stopped, the stop is taken to reach every region.
    const unknown = coverageSourcesOf(storeOf(events, [RECEIPT, EU_READ]), T(-60), watchOf(T(60)));
    expect(unknown.map((s) => s.dark)).toEqual([[{ from: STOP.time, to: null }], [{ from: STOP.time, to: null }]]);
  });

  it("the start that follows ends the dark: the case leaves Blinded and the gap is told once, from A to B", () => {
    // Someone outside the case stops the trail after the case's actors were last seen, and starts it again.
    const bench = { arn_h: h("b"), handle: "user-11", access_key_h: h("c") };
    const stop = ev(9, 182, { event_source: "cloudtrail.amazonaws.com", event_name: "StopLogging" }, bench);
    const start = ev(10, 188, { event_source: "cloudtrail.amazonaws.com", event_name: "StartLogging" }, bench);
    const stopped = storeOf([...BASE, stop], [RECEIPT, EU_READ]);
    const still = { ...input(BASE), store: stopped, sources: coverageSourcesOf(stopped, T(-60), watchOf(T(60))) };
    expect(decideCases(still).cases.map((c) => c.case.phase)).toContain("blind");
    const events = [...BASE, stop, start];
    const store = storeOf(events, [RECEIPT, EU_READ], [trail(T(189), { logging: true })]);
    const sources = coverageSourcesOf(store, T(-60), watchOf(T(60)));
    expect(sources.map((s) => s.dark)).toEqual([
      [{ from: stop.time, to: start.time }],
      [{ from: stop.time, to: start.time }],
    ]);
    const i = { ...input(BASE), store, sources };
    expect(blinded(i)).toEqual([]);
    const out = decideCases(i).cases;
    expect(out.map((c) => c.case.phase)).not.toContain("blind");
    expect(out.flatMap((c) => c.phase.gaps ?? [])).toContainEqual({
      id: `trail:${ACCOUNT}:${REGION}`,
      from: stop.time,
      to: start.time,
    });
    const told = shown(i).map((c) => trailLines(c.could_not_check).map((s) => JSON.stringify(s)));
    const lines = told.find((l) => l.length > 0) ?? [];
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain("09:02 UTC");
    expect(lines[0]).toContain("09:08 UTC");
    expect(lines[0]).not.toContain("went dark");
    // Sources dark over the same window are one gap on the case, named once; another window is its own line.
    const [r] = decideCases(i).cases;
    if (r === undefined) throw new Error("no case");
    const window = { from: stop.time, to: start.time };
    const gaps = [
      { id: `trail:${ACCOUNT}:${REGION}`, ...window },
      { id: `trail:${ACCOUNT}:${EU}`, ...window },
      { id: `trail:${ACCOUNT}:${REGION}`, from: T(100), to: T(110) },
    ];
    const many = consoleCaseOf(
      { ...r, phase: { ...r.phase, gaps } },
      {
        store,
        handles: new HandleTable({ rng: () => Math.random() }) as never,
        defend_on: false,
        plan: null,
        narrative: null,
        narrative_off: say`none`,
        dark_since: null,
      },
    ).could_not_check.flatMap((s) => trailLines([s]).map((x) => JSON.stringify(x)));
    expect(many).toHaveLength(2);
    expect(many.filter((l) => l.includes("1 more log source"))).toHaveLength(1);
  });

  it("the case's own session stops the trail, acts, and starts it again: the gap is told once, from the stop to the start", () => {
    // The ops session seen at the AssumeRole that minted it stops the trail, acts, restarts it and keeps acting.
    const stop = ev(9, 182, { event_source: "cloudtrail.amazonaws.com", event_name: "StopLogging" }, asOps);
    const act = ev(10, 184, { event_source: "iam.amazonaws.com", event_name: "AttachRolePolicy" }, asOps);
    const start = ev(11, 188, { event_source: "cloudtrail.amazonaws.com", event_name: "StartLogging" }, asOps);
    const after = ev(12, 189, { event_source: "iam.amazonaws.com", event_name: "ListRoles", read_only: true }, asOps);
    const gapsOf = (events: EventRecord[], watch: string) => {
      const store = storeOf(events, [RECEIPT], [trail(T(189), { logging: true })]);
      const i = { ...input(events), store, sources: coverageSourcesOf(store, T(-60), watchOf(watch)) };
      const out = decideCases(i).cases;
      expect(out.map((c) => c.case.phase)).not.toContain("blind");
      expect(out.flatMap((c) => c.phase.dark)).toEqual([]);
      expect(blinded(i)).toEqual([]);
      return {
        gaps: out.flatMap((c) => c.phase.gaps ?? []),
        told: shown(i).flatMap((c) => trailLines(c.could_not_check)),
      };
    };
    const window = { id: `trail:${ACCOUNT}:${REGION}`, from: stop.time, to: start.time };
    // The restart is the session's last call, or a later call is.
    for (const events of [
      [...BASE, stop, act, start],
      [...BASE, stop, act, start, after],
    ]) {
      const { gaps, told } = gapsOf(events, T(60));
      expect(gaps).toEqual([window]);
      expect(told).toHaveLength(1);
      expect(JSON.stringify(told[0])).toContain("was off from");
      expect(JSON.stringify(told[0])).toContain("09:02 UTC");
      expect(JSON.stringify(told[0])).toContain("09:08 UTC");
    }
    // Watched from between the stop and the start: only the watched part is a gap. Watched from after it: none.
    expect(gapsOf([...BASE, stop, act, start], T(185)).gaps).toEqual([{ ...window, from: T(185) }]);
    expect(gapsOf([...BASE, stop, act, start, after], T(188.5))).toEqual({ gaps: [], told: [] });
  });
});

describe("a stop reaches only where the trail it stopped logs", () => {
  const EU = "eu-west-1";
  const EU_READ = { ...RECEIPT, region: EU };
  const S_KEY = h("d");
  const M_KEY = h("e");
  const watch = T(60);
  const sourcesOf = (store: EvidenceStore) => coverageSourcesOf(store, T(-60), watch);
  const byRegion = (store: EvidenceStore) => Object.fromEntries(sourcesOf(store).map((s) => [s.region, s.dark]));
  const naming = (e: EventRecord, key: KeyedHash) =>
    ({ ...e, resources: [{ type: "AWS::CloudTrail::Trail", arn_h: key, handle: "res-3" }] }) as EventRecord;
  // A single-region trail S and a multi-region trail M, both homed in REGION; S is stopped after the watch began.
  const S_OFF = trail(T(125), { logging: false, stopped: STOP.time, multi: false, name: "s", key: S_KEY });
  const S_ON = trail(T(100), { logging: true, multi: false, name: "s", key: S_KEY, started: T(-300) });
  const M_STALE = trail(T(50), { logging: true, name: "m", key: M_KEY, started: T(-300) });
  const M_FRESH = trail(T(185), { logging: true, name: "m", key: M_KEY, started: T(-300) });

  it("a single-region trail stopped beside a multi-region one: no region dark, no gap, no Blinded", () => {
    // The multi-region trail read before the stop (a change check) and after it (a full run).
    for (const m of [M_STALE, M_FRESH]) {
      const events = [...BASE, STOP];
      const store = storeOf(events, [RECEIPT, EU_READ], [S_OFF, m]);
      expect(byRegion(store)).toEqual({ [REGION]: [], [EU]: [] });
      const out = decideCases({ ...input(events), store, sources: sourcesOf(store) });
      expect(out.cases.map((c) => c.case.phase)).not.toContain("blind");
      expect(out.notices.filter((n) => n.kind === "blinded")).toEqual([]);
      expect(out.cases.flatMap((c) => c.phase.gaps ?? [])).toEqual([]);
    }
  });

  it("the trail a stop names by its resources is the one stopped, its status re-read or not", () => {
    const s = naming(STOP, S_KEY);
    expect(byRegion(storeOf([...BASE, s], [RECEIPT, EU_READ], [S_ON, M_STALE]))).toEqual({ [REGION]: [], [EU]: [] });
    // The multi-region trail named: every region it logs is dark, but not the one the single-region trail still logs.
    const m = naming(STOP, M_KEY);
    expect(byRegion(storeOf([...BASE, m], [RECEIPT, EU_READ], [S_ON, M_STALE]))).toEqual({
      [REGION]: [],
      [EU]: [{ from: STOP.time, to: null }],
    });
  });

  it("a stop no resource or status ties to a trail still reaches every region the trails homed there log", () => {
    const store = storeOf([...BASE, STOP], [RECEIPT, EU_READ], [S_ON, M_STALE]);
    expect(byRegion(store)).toEqual({
      [REGION]: [{ from: STOP.time, to: null }],
      [EU]: [{ from: STOP.time, to: null }],
    });
    // Back only where every trail that logs the region reads logging after it.
    const m = trail(T(185), { logging: true, name: "m", key: M_KEY });
    expect(byRegion(storeOf([...BASE, STOP], [RECEIPT, EU_READ], [S_ON, m]))).toEqual({
      [REGION]: [{ from: STOP.time, to: null }],
      [EU]: [{ from: STOP.time, to: T(185) }],
    });
    // A trail logging since before it, read after it, logs the region throughout: nothing dark.
    expect(byRegion(storeOf([...BASE, STOP], [RECEIPT, EU_READ], [S_ON, M_FRESH]))).toEqual({
      [REGION]: [],
      [EU]: [],
    });
    // A start tied to a trail ends no stop tied to none.
    const named = naming(START, M_KEY);
    expect(byRegion(storeOf([...BASE, STOP, named], [RECEIPT, EU_READ], [S_ON, M_STALE]))[EU]).toEqual([
      { from: STOP.time, to: null },
    ]);
    // A start that names a trail not logging a region ends nothing there.
    const start = naming(START, S_KEY);
    expect(byRegion(storeOf([...BASE, STOP, start], [RECEIPT, EU_READ], [S_ON, M_STALE]))[EU]).toEqual([
      { from: STOP.time, to: null },
    ]);
  });

  it("a stop is tied by time only to a trail homed where it was made", () => {
    // A trail homed elsewhere that stopped at the same moment is not the one this call stopped.
    const x = trail(T(185), { logging: false, stopped: STOP.time, home: EU, name: "x", key: h("f") });
    expect(byRegion(storeOf([...BASE, STOP], [RECEIPT, EU_READ], [S_ON, x]))[REGION]).toEqual([
      { from: STOP.time, to: null },
    ]);
  });

  it("a start tied to no trail ends no trail's stop: the stopped trail is back only by its own status", () => {
    const s = naming(STOP, S_KEY);
    const back = trail(T(185), { logging: true, multi: false, name: "s", key: S_KEY });
    expect(byRegion(storeOf([...BASE, s, START], [RECEIPT], [back]))).toEqual({
      [REGION]: [{ from: STOP.time, to: T(185) }],
    });
  });

  it("windows that overlap are told as one", () => {
    const selectors = ev(13, 110, { event_source: "cloudtrail.amazonaws.com", event_name: "PutEventSelectors" }, asOps);
    const s = trail(T(185), { logging: false, stopped: STOP.time, multi: false, name: "s", key: S_KEY });
    expect(byRegion(storeOf([...BASE, selectors, STOP], [RECEIPT], [s]))).toEqual({
      [REGION]: [{ from: selectors.time, to: null }],
    });
  });

  it("a window closes at the stopped trail's own start, however late its status is read", () => {
    const s = naming(STOP, S_KEY);
    for (const read of [T(150), T(185)]) {
      const back = trail(read, {
        logging: true,
        stopped: STOP.time,
        started: T(130),
        multi: false,
        name: "s",
        key: S_KEY,
      });
      expect(byRegion(storeOf([...BASE, s], [RECEIPT], [back]))).toEqual({
        [REGION]: [{ from: STOP.time, to: T(130) }],
      });
    }
  });

  it("a hold from before the watch gives way to a stop after it, and the gap is dated from that stop", () => {
    const b = trail(T(50), { logging: true, name: "b", key: h("f"), started: T(-300) });
    const selectors = ev(11, 30, { event_source: "cloudtrail.amazonaws.com", event_name: "PutEventSelectors" }, asOps);
    const other = ev(12, 40, { event_source: "cloudtrail.amazonaws.com", event_name: "StopLogging" }, asOps);
    for (const before of [selectors, other]) {
      // The later stop's trail not re-read: dark from that stop.
      expect(byRegion(storeOf([...BASE, before, STOP], [RECEIPT], [b]))).toEqual({
        [REGION]: [{ from: STOP.time, to: null }],
      });
      // Started again: the gap runs from that stop, not from the watch's start.
      expect(byRegion(storeOf([...BASE, before, STOP, START], [RECEIPT], [b]))).toEqual({
        [REGION]: [{ from: STOP.time, to: START.time }],
      });
    }
  });
});

describe("a trail call is tied to its trail by the name it was called with", () => {
  const EU = "eu-west-1";
  const EU_READ = { ...RECEIPT, region: EU };
  const keyed = keyedHasher();
  const arnOf = (name: string, home = REGION) => `arn:aws:cloudtrail:${home}:${ACCOUNT}:trail/${name}`;
  const ctx = {
    keyed,
    handles: new HandleTable({ rng: seededRng(5) }),
    ipClass: IpClassifier.from([], [], [], [], []),
    orgAccounts: new Set([ACCOUNT]),
  };
  let serial = 0;
  // A trail call as LookupEvents' CloudTrailEvent carries it: no resources, the trail named by the request alone.
  const call = (name: string, min: number, trailName: string, extra: Record<string, unknown> = {}): EventRecord => {
    const at = T(min);
    const raw = {
      awsRegion: REGION,
      eventCategory: "Management",
      eventID: `5f0c1d2e-3a4b-4c5d-8e6f-${String(++serial).padStart(12, "0")}`,
      eventName: name,
      eventSource: "cloudtrail.amazonaws.com",
      eventTime: at,
      eventType: "AwsApiCall",
      eventVersion: "1.11",
      managementEvent: true,
      readOnly: false,
      recipientAccountId: ACCOUNT,
      requestID: `0b6d7c1a-2e3f-4a5b-9c8d-${String(serial).padStart(12, "0")}`,
      requestParameters: name === "PutEventSelectors" ? { trailName } : { name: trailName },
      responseElements: null,
      sourceIPAddress: "198.51.100.41",
      tlsDetails: { tlsVersion: "TLSv1.3", cipherSuite: "TLS_AES_128_GCM_SHA256" },
      userAgent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
      userIdentity: {
        type: "AssumedRole",
        principalId: "AROAEXAMPLEBENCH:bench",
        arn: `arn:aws:sts::${ACCOUNT}:assumed-role/bench/bench`,
        accountId: ACCOUNT,
        accessKeyId: "ASIAEXAMPLEBENCH0001",
        sessionContext: { sessionIssuer: { type: "Role", arn: `arn:aws:iam::${ACCOUNT}:role/bench` } },
      },
      ...extra,
    };
    const r = normaliseCloudTrailRecord(raw, ctx);
    if (!r.ok) throw new Error(r.detail);
    return r.record;
  };
  const watch = T(60);
  const sourcesOf = (store: EvidenceStore) => coverageSourcesOf(store, T(-60), watch);
  const byRegion = (store: EvidenceStore) => Object.fromEntries(sourcesOf(store).map((s) => [s.region, s.dark]));
  const decided = (events: EventRecord[], store: EvidenceStore) =>
    decideCases({ ...input(events), store, sources: sourcesOf(store) });
  const shown = (events: EventRecord[], store: EvidenceStore) =>
    decided(events, store).cases.map((r) =>
      consoleCaseOf(r, {
        store,
        handles: new HandleTable({ rng: () => Math.random() }) as never,
        defend_on: false,
        plan: null,
        narrative: null,
        narrative_off: say`none`,
        dark_since: null,
      }).could_not_check.flatMap((l) => trailLines([l]).map((x) => JSON.stringify(x))),
    );
  const single = (observed: string, o: { logging: boolean; stopped?: string; started?: string }, name = "s") =>
    trail(observed, { ...o, multi: false, name, key: keyed(arnOf(name)) });
  const multi = (observed: string, records: "management" | "data" = "management") =>
    trail(observed, { logging: true, started: T(-300), name: "m", key: keyed(arnOf("m")), records });

  it("a single-region trail stopped and started twice beside a multi-region one homed with it: nothing dark", () => {
    // The second pair names the trail by its ARN, the first by its bare name.
    const events = [
      ...BASE,
      call("StopLogging", 100, "s"),
      call("StartLogging", 110, "s"),
      call("StopLogging", 130, arnOf("s")),
      call("StartLogging", 140, arnOf("s")),
    ];
    const fresh = [single(T(185), { logging: true, stopped: T(130), started: T(140) }), multi(T(185))];
    // A status read older than the stops.
    const stale = [single(T(50), { logging: true, started: T(-300) }), multi(T(50))];
    for (const records of [fresh, stale]) {
      const store = storeOf(events, [RECEIPT, EU_READ], records);
      expect(byRegion(store)).toEqual({ [REGION]: [], [EU]: [] });
      const out = decided(events, store);
      expect(out.cases.map((c) => c.case.phase)).not.toContain("blind");
      expect(out.notices.filter((n) => n.kind === "blinded")).toEqual([]);
      expect(out.cases.flatMap((c) => c.phase.gaps ?? [])).toEqual([]);
    }
  });

  it("the only trail of its region: dark from the stop in its home region only, then one gap after the start", () => {
    const eu = trail(T(185), { logging: true, multi: false, home: EU, name: "eu", key: keyed(arnOf("eu", EU)) });
    // After the case's actors were last seen.
    const stop = call("StopLogging", 182, "s");
    const stopped = [...BASE, stop];
    const off = storeOf(stopped, [RECEIPT, EU_READ], [single(T(185), { logging: false, stopped: stop.time }), eu]);
    expect(byRegion(off)).toEqual({ [REGION]: [{ from: stop.time, to: null }], [EU]: [] });
    expect(decided(stopped, off).cases.map((c) => c.case.phase)).toContain("blind");
    const start = call("StartLogging", 188, arnOf("s"));
    const back = [...stopped, start];
    const status = single(T(189), { logging: true, stopped: stop.time, started: start.time });
    const on = storeOf(back, [RECEIPT, EU_READ], [status, eu]);
    expect(byRegion(on)).toEqual({ [REGION]: [{ from: stop.time, to: start.time }], [EU]: [] });
    expect(decided(back, on).cases.map((c) => c.case.phase)).not.toContain("blind");
    const lines = shown(back, on).filter((l) => l.length > 0);
    expect(lines.map((l) => l.length)).toEqual([1]);
  });

  it("a start that names another trail ends no stop of this one", () => {
    const stop = call("StopLogging", 100, "s");
    for (const decoy of [call("StartLogging", 110, "decoy"), call("StartLogging", 110, arnOf("decoy", EU))]) {
      const store = storeOf(
        [...BASE, stop, decoy],
        [RECEIPT],
        [single(T(105), { logging: false, stopped: stop.time })],
      );
      expect(byRegion(store)).toEqual({ [REGION]: [{ from: stop.time, to: null }] });
    }
    // The stopped trail's status not read yet: its stop is tied to no trail, and only a start of that trail ends it.
    const stale = trail(T(50), { logging: true, started: T(-300), name: "m", key: keyed(arnOf("m")) });
    const untied = call("StopLogging", 100, "new");
    expect(byRegion(storeOf([...BASE, untied, call("StartLogging", 110, "decoy")], [RECEIPT], [stale]))).toEqual({
      [REGION]: [{ from: untied.time, to: null }],
    });
    const own = call("StartLogging", 120, arnOf("new"));
    expect(byRegion(storeOf([...BASE, untied, own], [RECEIPT], [stale]))).toEqual({
      [REGION]: [{ from: untied.time, to: own.time }],
    });
  });

  it("every start the read holds is listed on every source it read, with the trail it names; one naming none is none", () => {
    const eu = trail(T(185), { logging: true, multi: false, home: EU, name: "eu", key: keyed(arnOf("eu", EU)) });
    const statuses = [single(T(105), { logging: true, started: T(-300) }), eu];
    const MEMBER = "210987654321";
    const reads = [RECEIPT, EU_READ, { ...RECEIPT, account: MEMBER }];
    const startsOf = (store: EvidenceStore) =>
      sourcesOf(store).map((s) => [s.account, s.region, s.starts ?? []] as const);
    const S = keyed(arnOf("s"));
    const own = call("StartLogging", 120, arnOf("s"));
    const decoy = call("StartLogging", 120, "decoy");
    // Whether or not a trail status was read, in every account and Region the read covers: only the same trail's
    // held window closes on it (heldDarkUnder).
    for (const records of [statuses, []]) {
      for (const [e, named] of [
        [own, S],
        [decoy, keyed(arnOf("decoy"))],
      ] as const) {
        const listed = startsOf(storeOf([...BASE, e], reads, records));
        expect(listed.length).toBe(3);
        for (const [, , starts] of listed) expect(starts).toEqual([{ at: e.time, trail: named, tid: e.tid }]);
      }
    }
    expect(startsOf(storeOf([...BASE, call("StartLogging", 120, "")], reads, [])).flatMap(([, , x]) => x)).toEqual([]);
    // A start that failed is no start; one that names its trail only in its resources is a start of that trail.
    const failed = call("StartLogging", 120, arnOf("s"), { errorCode: "AccessDenied" });
    expect(startsOf(storeOf([...BASE, failed], reads, [])).flatMap(([, , x]) => x)).toEqual([]);
    const byResource = call("StartLogging", 120, "", {
      resources: [{ type: "AWS::CloudTrail::Trail", ARN: arnOf("s"), accountId: ACCOUNT }],
    });
    for (const [, , x] of startsOf(storeOf([...BASE, byResource], reads, [])))
      expect(x).toEqual([{ at: byResource.time, trail: S, tid: byResource.tid }]);
    // Every successful stop is listed the same way; a failed one is none.
    const stopsOf = (events: EventRecord[]) =>
      sourcesOf(storeOf([...BASE, ...events], reads, [])).map((x) => x.stops ?? []);
    const stopped = call("StopLogging", 110, "s");
    for (const x of stopsOf([stopped])) expect(x).toEqual([{ at: stopped.time, trail: S, tid: stopped.tid }]);
    const refused = call("StopLogging", 110, "s", { errorCode: "AccessDenied" });
    for (const x of stopsOf([refused])) expect(x).toEqual([]);
  });

  it("a gap line on a case with no named actor does not say the source is logging while it is off again", () => {
    const stop = call("StopLogging", 100, "s");
    const start = call("StartLogging", 110, arnOf("s"));
    const again = call("StopLogging", 182, "s");
    const events = [...BASE, stop, start, again];
    const store = storeOf(events, [RECEIPT], [single(T(185), { logging: false, stopped: again.time })]);
    const r = decided(events, store).cases[0] as CaseRecord;
    const id = sourcesOf(store)[0]?.id as string;
    // As the coverage rules judge a case with no actor: the source off now is named as not read in full.
    const phase = casePhase({
      now: T(186),
      tick_ms: 15 * 60_000,
      actors: [],
      evidence: [{ account: ACCOUNT as never, region: REGION as never, first_seen: T(90), last_seen: T(95) }],
      sources: sourcesOf(store),
    });
    expect([phase.phase, phase.dark, phase.unread]).toEqual(["quiet", [], [id]]);
    expect(phase.gaps?.length).toBe(1);
    const page = (p: typeof phase) =>
      JSON.stringify(
        consoleCaseOf(
          { ...r, case: { ...r.case, actors: [] }, phase: p },
          {
            store,
            handles: new HandleTable({ rng: () => Math.random() }) as never,
            defend_on: false,
            plan: null,
            narrative: null,
            narrative_off: say`none`,
            dark_since: null,
          },
        ).could_not_check,
      );
    expect(page(phase)).toContain("was off from");
    expect(page(phase)).not.toContain("it is logging again");
    // Once it is back, the same window says so.
    expect(page({ ...phase, unread: [] })).toContain("it is logging again");
  });

  it("an open window names only the trails a start brings back: read not logging, with management selectors", () => {
    const S = keyed(arnOf("s"));
    const of = (events: EventRecord[], o: { logging: boolean; records: "management" | "data" | "unread" }) =>
      sourcesOf(
        storeOf(
          [...BASE, ...events],
          [RECEIPT],
          [
            single(T(185), {
              logging: o.logging,
              stopped: o.logging ? undefined : T(100),
              records: o.records,
            } as never),
          ],
        ),
      )[0];
    const stop = call("StopLogging", 100, "s");
    // Stopped, with management selectors: named.
    expect(of([stop], { logging: false, records: "management" })?.stopped).toEqual([S]);
    // Logging, its selectors cut to data events: the Region is dark, and no trail is named.
    const cut = of([call("PutEventSelectors", 102, "s")], { logging: true, records: "data" });
    expect(cut?.dark.some((w) => w.to === null)).toBe(true);
    expect(cut?.stopped).toBeUndefined();
    // A stop after a status read as logging: the Region is dark, and the trail is not named.
    const stale = sourcesOf(
      storeOf([...BASE, stop], [RECEIPT], [single(T(50), { logging: true, started: T(-300) })]),
    )[0];
    expect(stale?.dark.some((w) => w.to === null)).toBe(true);
    expect(stale?.stopped).toBeUndefined();
    // Stopped and selector-cut, or stopped with its selectors not read: not named.
    expect(
      of([stop, call("PutEventSelectors", 102, "s")], { logging: false, records: "data" })?.stopped,
    ).toBeUndefined();
    const unread = of([stop], { logging: false, records: "unread" });
    expect(unread?.dark.some((w) => w.to === null)).toBe(true);
    expect(unread?.stopped).toBeUndefined();
  });

  it("a trail whose selectors were cut holds its window with no trail a start could close, in either order", () => {
    const S = keyed(arnOf("s"));
    const of = (events: EventRecord[], records: "management" | "data") =>
      sourcesOf(
        storeOf(
          [...BASE, ...events],
          [RECEIPT],
          [single(T(185), { logging: false, stopped: T(100), records } as never)],
        ),
      )[0];
    // A stop alone: the stopped trail holds the window.
    expect(of([call("StopLogging", 100, "s")], "management")?.stopped).toEqual([S]);
    for (const order of [
      [call("StopLogging", 100, "s"), call("PutEventSelectors", 102, "s")],
      [call("PutEventSelectors", 98, "s"), call("StopLogging", 100, "s")],
    ]) {
      const src = of(order, "data");
      expect(src?.dark.some((w) => w.to === null)).toBe(true);
      expect(src?.stopped).toBeUndefined();
      // Read by a check with no trail status, the selector change tied to no trail holds no trail either.
      const tick = sourcesOf(storeOf([...BASE, ...order], [RECEIPT], []))[0];
      expect(tick?.stopped).toBeUndefined();
    }
  });

  it("a stop and a start name one trail whether by its name or its ARN, and the stop names the trail it holds dark", () => {
    const of = (events: EventRecord[], records: EvidenceRecord[] = []) =>
      sourcesOf(storeOf([...BASE, ...events], [RECEIPT], records))[0];
    const S = keyed(arnOf("s"));
    for (const [stopName, startName] of [
      ["s", arnOf("s")],
      [arnOf("s"), "s"],
    ] as const) {
      const stop = call("StopLogging", 100, stopName);
      // Named when its status was read off; with no status read (a tick's check), by the name its request gave.
      expect(of([stop], [single(T(105), { logging: false, stopped: stop.time })])?.stopped).toEqual([S]);
      expect(of([stop])?.stopped).toEqual([S]);
      const start = call("StartLogging", 120, startName);
      expect(of([stop, start])?.starts).toEqual([{ at: start.time, trail: S, tid: start.tid }]);
      expect(of([stop, start])?.stopped).toBeUndefined();
    }
  });

  it("only a trail whose selectors record management writes logs a region for another trail's stop", () => {
    const stop = call("StopLogging", 100, "s");
    const events = [...BASE, stop];
    const s = single(T(185), { logging: false, stopped: stop.time });
    const store = storeOf(events, [RECEIPT, EU_READ], [s, multi(T(185), "data")]);
    expect(byRegion(store)).toEqual({ [REGION]: [{ from: stop.time, to: null }], [EU]: [] });
    expect(decided(events, store).cases.map((c) => c.case.phase)).toContain("blind");
    // A trail whose selectors were not read clears nothing, beside a trail that records them or alone.
    const unread = trail(T(185), {
      logging: true,
      started: T(-300),
      name: "m",
      key: keyed(arnOf("m")),
      records: "unread",
    });
    const alone = trail(T(185), {
      logging: false,
      stopped: stop.time,
      multi: false,
      name: "s",
      key: keyed(arnOf("s")),
      records: "unread",
    });
    for (const stopped of [s, alone]) {
      expect(byRegion(storeOf(events, [RECEIPT, EU_READ], [stopped, unread]))[REGION]).toEqual([
        { from: stop.time, to: null },
      ]);
    }
    // A stop tied to no trail is not answered by a trail that does not record management writes.
    const untied = storeOf([...BASE, STOP], [RECEIPT], [multi(T(185), "data")]);
    expect(byRegion(untied)).toEqual({ [REGION]: [{ from: STOP.time, to: null }] });
  });

  it("counts a trail's selectors as logging a region only when they record management write calls", () => {
    const stop = call("StopLogging", 100, "s");
    const s = single(T(185), { logging: false, stopped: stop.time });
    const field = (Field: string, ...Equals: string[]) => ({ Field, Equals });
    const shapes: [Record<string, unknown>, boolean][] = [
      [{ EventSelectors: [{ ReadWriteType: "WriteOnly", IncludeManagementEvents: true }] }, true],
      [{ EventSelectors: [{ ReadWriteType: "All" }] }, true],
      [{ EventSelectors: [{ ReadWriteType: "ReadOnly", IncludeManagementEvents: true }] }, false],
      [{ EventSelectors: [{ ReadWriteType: "All", IncludeManagementEvents: false }] }, false],
      [{ AdvancedEventSelectors: [{ FieldSelectors: [field("eventCategory", "Management")] }] }, true],
      [
        {
          AdvancedEventSelectors: [
            { FieldSelectors: [field("eventCategory", "Management"), field("readOnly", "false")] },
          ],
        },
        true,
      ],
      [
        {
          AdvancedEventSelectors: [
            { FieldSelectors: [field("eventCategory", "Management"), field("readOnly", "true")] },
          ],
        },
        false,
      ],
    ];
    for (const [records, logs] of shapes) {
      const m = trail(T(185), { logging: true, started: T(-300), name: "m", key: keyed(arnOf("m")), records });
      expect([records, byRegion(storeOf([...BASE, stop], [RECEIPT], [s, m]))[REGION]]).toEqual([
        records,
        logs ? [] : [{ from: stop.time, to: null }],
      ]);
    }
  });

  it("a selector change that drops management writes on the only trail is dark from the change once read", () => {
    const put = call("PutEventSelectors", 100, "s");
    const events = [...BASE, put];
    const data = trail(T(185), {
      logging: true,
      started: T(-300),
      multi: false,
      name: "s",
      key: keyed(arnOf("s")),
      records: "data",
    });
    expect(byRegion(storeOf(events, [RECEIPT], [data]))).toEqual({ [REGION]: [{ from: put.time, to: null }] });
    // Stopped and started again since, it still records no management writes: dark from the change all along.
    const again = [...events, call("StopLogging", 120, "s"), call("StartLogging", 130, "s")];
    const restarted = { ...data, volatile: { Status: { StartLoggingTime: T(130) } } };
    expect(byRegion(storeOf(again, [RECEIPT], [restarted]))).toEqual({ [REGION]: [{ from: put.time, to: null }] });
    // Left without them before the watch began: history, nothing dark.
    expect(byRegion(storeOf([...BASE, call("PutEventSelectors", 30, "s")], [RECEIPT], [data]))).toEqual({
      [REGION]: [],
    });
    // Still recording management writes after the change: never dark.
    const kept = single(T(185), { logging: true, started: T(-300) });
    expect(byRegion(storeOf(events, [RECEIPT], [kept]))).toEqual({ [REGION]: [] });
  });

  it("a stop after the watch over a hold from before it, the trail never back between: dark from the watch", () => {
    const hold = call("StopLogging", 30, "s");
    const stop = call("StopLogging", 100, "s");
    const off = single(T(185), { logging: false, stopped: stop.time, started: T(-300) });
    expect(byRegion(storeOf([...BASE, hold, stop], [RECEIPT], [off]))).toEqual({
      [REGION]: [{ from: watch, to: null }],
    });
    const start = call("StartLogging", 150, "s");
    const on = single(T(185), { logging: true, stopped: stop.time, started: start.time });
    expect(byRegion(storeOf([...BASE, hold, stop, start], [RECEIPT], [on]))).toEqual({
      [REGION]: [{ from: watch, to: start.time }],
    });
    // No start recorded, the status off: never back between.
    const unknown = single(T(185), { logging: false, stopped: stop.time });
    expect(byRegion(storeOf([...BASE, hold, stop], [RECEIPT], [unknown]))).toEqual({
      [REGION]: [{ from: watch, to: null }],
    });
    // Its status says it started between the two: dark only from the later stop.
    const between = single(T(185), { logging: false, stopped: stop.time, started: T(80) });
    expect(byRegion(storeOf([...BASE, hold, stop], [RECEIPT], [between]))).toEqual({
      [REGION]: [{ from: stop.time, to: null }],
    });
  });

  // Stops are read by name over the whole window, and so are starts. A start the by-name read did not reach is only in
  // the write sample, which a starved read cuts short, holding every call only from where it reached.
  const cutAt = (min: number) => ({ ...RECEIPT, status: "PARTIAL", reason: "Throttled", reached_from: T(min) });
  const CUT = cutAt(100);
  const NONE = { ...RECEIPT, status: "FAILED", reason: "AccessDenied" };
  const startsRead = (drained: boolean) => [
    {
      account: ACCOUNT,
      region: REGION,
      families: [
        {
          family: "trail_start",
          status: drained ? "OK" : "PARTIAL",
          ...(drained ? {} : { reason: "Throttled" }),
          names: [
            { name: "StartLogging", pages: 1, rows: 1, exhausted: drained, ...(drained ? {} : { stop: "Throttled" }) },
          ],
        },
      ],
    },
  ];
  const read = (events: EventRecord[], receipt: unknown, records: EvidenceRecord[], starts?: boolean) =>
    storeOf(events, [receipt], records, T(200), starts === undefined ? undefined : startsRead(starts));
  const readFrom = (store: EvidenceStore) => sourcesOf(store).find((s) => s.region === REGION)?.read_from;
  const reads = [
    ["a whole read", RECEIPT, undefined],
    ["a read cut short after the watch began, its starts read by name", CUT, true],
    ["a read cut short after the watch began, its starts not read to the end", CUT, false],
    ["a read that holds nothing", NONE, undefined],
  ] as const;

  for (const [name, receipt, starts] of reads) {
    // Every start after the stops is in the store.
    const whole = receipt === RECEIPT || starts === true;
    const none = receipt === NONE;

    it(`${name}: the day run by run tells only the real stop's window`, () => {
      // Stopped and started again before the watch; only a whole read holds that start.
      const before = [call("StopLogging", 30, "s"), ...(whole ? [call("StartLogging", 31.5, "s")] : [])];
      // A re-apply starts the trail while it logs, after the watch began.
      const noop = call("StartLogging", 120, "s");
      const quiet = read(
        [...BASE, ...before, noop],
        receipt,
        [single(T(130), { logging: true, started: noop.time })],
        starts,
      );
      expect(byRegion(quiet)).toEqual({ [REGION]: [] });
      const stop = call("StopLogging", 150, arnOf("s"));
      const start = call("StartLogging", 151.5, arnOf("s"));
      const status = single(T(185), { logging: true, stopped: stop.time, started: start.time });
      const day = [...BASE, ...before, noop, stop, start];
      const store = read(day, receipt, [status], starts);
      // A read that holds nothing dates no stop a start closed: the source is unread.
      expect(byRegion(store)).toEqual({ [REGION]: none ? [] : [{ from: stop.time, to: start.time }] });
      if (none) return;
      // Told once a case.
      const told = shown(day, store).map((c) => c.filter((l) => l.includes("was off from")).length);
      expect(told.some((n) => n === 1)).toBe(true);
      expect(told.every((n) => n <= 1)).toBe(true);
    });

    it(`${name}: a start on a trail already logging opens nothing, alone or twice`, () => {
      const one = call("StartLogging", 120, "s");
      const two = call("StartLogging", 140, arnOf("s"));
      for (const [events, started] of [
        [[one], one.time],
        [[one, two], two.time],
      ] as const) {
        const status = single(T(185), { logging: true, started });
        expect(byRegion(read([...BASE, ...events], receipt, [status], starts))).toEqual({ [REGION]: [] });
        // Over a stop from before the watch. A read holding every start after it: the trail was off at the watch's
        // start, until the first. Otherwise a start the read lacks may have answered it, and the source is unread
        // until the first start it holds.
        const held = read([...BASE, call("StopLogging", 30, "s"), ...events], receipt, [status], starts);
        expect(byRegion(held)).toEqual({ [REGION]: whole ? [{ from: watch, to: one.time }] : [] });
        if (!whole && !none) expect(readFrom(held)).toBe(one.time);
      }
    });

    it(`${name}: a stop from before the watch with no start after it`, () => {
      const hold = call("StopLogging", 30, "s");
      // Its start in the read, no later call: nothing.
      const answered = [hold, call("StartLogging", 31.5, "s")];
      const on = single(T(185), { logging: true, stopped: hold.time, started: T(31.5) });
      expect(byRegion(read([...BASE, ...answered], receipt, [on], starts))).toEqual({ [REGION]: [] });
      // Its start missing from the read, the status logging since before the watch: nothing.
      const early = single(T(185), { logging: true, stopped: hold.time, started: T(40) });
      expect(byRegion(read([...BASE, hold], receipt, [early], starts))).toEqual({ [REGION]: [] });
      // The status still off: dark from the watch's start.
      const off = single(T(185), { logging: false, stopped: hold.time, started: T(-300) });
      expect(byRegion(read([...BASE, hold], receipt, [off], starts))).toEqual({
        [REGION]: [{ from: watch, to: null }],
      });
    });

    it(`${name}: a stop after the watch began, answered by its start, is its own window`, () => {
      const stop = call("StopLogging", 150, "s");
      const start = call("StartLogging", 160, "s");
      const status = single(T(185), { logging: true, stopped: stop.time, started: start.time });
      expect(byRegion(read([...BASE, stop, start], receipt, [status], starts))).toEqual({
        [REGION]: none ? [] : [{ from: stop.time, to: start.time }],
      });
      // Over a hold from before the watch: from the watch's start when the read holds every start since the hold,
      // else from the later stop.
      const held = [call("StopLogging", 30, "s"), stop, start];
      expect(byRegion(read([...BASE, ...held], receipt, [status], starts))).toEqual({
        [REGION]: none ? [] : [{ from: whole ? watch : stop.time, to: start.time }],
      });
      // Still off, its status holding no start time: the status says it is off now.
      const off = single(T(185), { logging: false, stopped: stop.time });
      expect(byRegion(read([...BASE, call("StopLogging", 30, "s"), stop], receipt, [off], starts))).toEqual({
        [REGION]: [{ from: whole ? watch : stop.time, to: null }],
      });
    });
  }

  // The write sample reached back to T(130); a stop at T(120) after the watch began, its start at T(121.5), and a
  // re-apply's start on the trail while it logs at T(140), which the status records as its last start.
  const REACHED = cutAt(130);
  const realStart = call("StartLogging", 121.5, "s");
  const noopStart = call("StartLogging", 140, "s");
  const restarted = single(T(185), { logging: true, stopped: T(120), started: noopStart.time });

  it("a stop after the watch, its start read by name, then a start on a trail already logging: the real window", () => {
    const store = read([...BASE, call("StopLogging", 120, "s"), realStart, noopStart], REACHED, [restarted], true);
    expect(byRegion(store)).toEqual({ [REGION]: [{ from: T(120), to: realStart.time }] });
  });

  it("the same with the starts not read to the end, its start lost: no window, the source unread until the next", () => {
    const store = read([...BASE, call("StopLogging", 120, "s"), noopStart], REACHED, [restarted], false);
    expect(byRegion(store)).toEqual({ [REGION]: [] });
    expect(readFrom(store)).toBe(noopStart.time);
    // Closed only by the status's own start: the same.
    const bare = read([...BASE, call("StopLogging", 120, "s")], REACHED, [restarted], false);
    expect(byRegion(bare)).toEqual({ [REGION]: [] });
    expect(readFrom(bare)).toBe(noopStart.time);
    // The status still off: dark from the stop.
    const off = single(T(185), { logging: false, stopped: T(120) });
    expect(byRegion(read([...BASE, call("StopLogging", 120, "s")], REACHED, [off], false))).toEqual({
      [REGION]: [{ from: T(120), to: null }],
    });
  });

  it("two stop and start pairs after the watch are two windows, never one across the first start", () => {
    const pairs = [
      call("StopLogging", 120, "s"),
      realStart,
      call("StopLogging", 150, "s"),
      call("StartLogging", 151.5, "s"),
    ];
    const status = single(T(185), { logging: true, stopped: T(150), started: T(151.5) });
    expect(byRegion(read([...BASE, ...pairs], REACHED, [status], true))).toEqual({
      [REGION]: [
        { from: T(120), to: realStart.time },
        { from: T(150), to: T(151.5) },
      ],
    });
    // The first start lost to a read that did not reach it: only the second pair, which the read holds whole.
    const lost = read([...BASE, ...pairs.filter((e) => e !== realStart)], REACHED, [status], false);
    expect(byRegion(lost)).toEqual({ [REGION]: [{ from: T(150), to: T(151.5) }] });
  });

  it("a trail stopped before the watch, still off at its start and turned on after it: from the watch's start", () => {
    const status = single(T(185), { logging: true, stopped: T(30), started: T(150) });
    const events = [...BASE, call("StopLogging", 30, "s"), call("StartLogging", 150, "s")];
    expect(byRegion(read(events, CUT, [status], true))).toEqual({ [REGION]: [{ from: watch, to: T(150) }] });
    expect(byRegion(read(events, RECEIPT, [status]))).toEqual({ [REGION]: [{ from: watch, to: T(150) }] });
  });

  it("a stop at the very time the read reached back to is held whole", () => {
    const at = cutAt(120);
    const pair = [call("StopLogging", 120, "s"), realStart];
    const on = single(T(185), { logging: true, stopped: T(120), started: realStart.time });
    expect(byRegion(read([...BASE, ...pair], at, [on], false))).toEqual({
      [REGION]: [{ from: T(120), to: realStart.time }],
    });
    // A second stop on the trail while it is off leaves the window where the first opened it.
    const again = [call("StopLogging", 120, "s"), call("StopLogging", 130, "s"), noopStart];
    expect(byRegion(read([...BASE, ...again], at, [restarted], false))).toEqual({
      [REGION]: [{ from: T(120), to: noopStart.time }],
    });
  });
});

describe("the case_plan proposal", () => {
  const r = decideCases(input(BASE)).cases[0]?.plan_request;
  if (r === null || r === undefined) throw new Error("no request");

  it("is written under proposals/defend/<hour>/<ULID>.json, a key the verifier reads as a proposal", () => {
    const p = casePlanProposal(r, {
      prefix: "wardensec/wd-test",
      instance_id: "wd-test",
      run_id: RUN_ID,
      created_ms: Date.parse("2026-09-08T09:20:00Z"),
      random: new Uint8Array(10),
    });
    expect(p.key).toMatch(/^wardensec\/wd-test\/proposals\/defend\/2026090809\/[0-9A-HJKMNP-TV-Z]{26}\.json$/);
    expect(inputOf(p.key.slice("wardensec/wd-test/".length))).toBe("proposals");
    const body = JSON.parse(new TextDecoder().decode(p.bytes));
    expect(body).toMatchObject({ v: 1, kind: CASE_PLAN_KIND, instance_id: "wd-test", run_id: RUN_ID });
    expect(body.request.requests.length).toBe(r.requests.length);
  });

  it("writes once per request that asks for something, and a failed write never stops the run", async () => {
    const empty = { ...r, requests: [], because: {} };
    const putBytesOnce = vi.fn().mockResolvedValueOnce("written").mockRejectedValueOnce(new Error("denied"));
    const at = { prefix: "wardensec/wd-test", instance_id: "wd-test", run_id: RUN_ID, created_ms: 0 };
    const res = await writeCasePlans({ putBytesOnce }, [r, empty, r], at);
    expect(putBytesOnce).toHaveBeenCalledTimes(2);
    expect(putBytesOnce.mock.calls[0]?.[0]).toMatch(/\/proposals\/defend\//);
    expect(res).toEqual({ written: 1, failed: 1 });
  });

  // The verifier plans from the case, never from the items: a role it may only fence still needs its ask.
  const at = { prefix: "wardensec/wd-test", instance_id: "wd-test", run_id: RUN_ID, created_ms: 0 };
  const asked = async (request: typeof r) => {
    const puts: [string, Uint8Array][] = [];
    await writeCasePlans({ putBytesOnce: async (key, bytes) => puts.push([key, bytes]) }, [request], at);
    return puts.map(([key, bytes]) => ({
      input: inputOf(key.slice("wardensec/wd-test/".length)),
      ...JSON.parse(new TextDecoder().decode(bytes)),
    }));
  };
  const roleOnly = (events: EventRecord[], activity?: unknown[]) => {
    const store = storeOf(events, undefined, undefined, undefined, undefined, activity);
    const seeds = buildCaseSeeds(store, []);
    const { [actorIdOf("principal", RS)]: role, [actorIdOf("session", K_S)]: session } = EXACT;
    const exact = { [actorIdOf("principal", RS)]: role, [actorIdOf("session", K_S)]: session } as typeof EXACT;
    const investigations = runPhaseA({ store, seeds, now: () => 0 }).cases;
    const request = decideCases(input(events, { store, seeds: seeds.cases, investigations, exact })).cases[0]
      ?.plan_request;
    if (request === null || request === undefined) throw new Error("no request");
    return request;
  };
  const other = ev(
    7,
    170,
    { event_name: "ListUsers", read_only: true },
    { ...asOps, arn_h: h("b"), access_key_h: h("c") },
  );

  it.each([
    ["shared_role_unverified", BASE, []],
    ["shared_role", [...BASE, other], undefined],
  ] as const)(
    "asks for a plan on a role actor skipped as %s, as the proposal the verifier reads",
    async (why, evs, act) => {
      const request = roleOnly([...evs], act === undefined ? undefined : [...act]);
      expect(request.requests).toEqual([]);
      expect(request.not_suggested.map((n) => n.reason)).toContain(why);
      expect(await asked(request)).toEqual([
        expect.objectContaining({
          input: "proposals",
          kind: CASE_PLAN_KIND,
          request: JSON.parse(JSON.stringify(request)),
        }),
      ]);
    },
  );

  it("shows an itemless queued proposal as preparing, not as nothing to suggest", () => {
    const store = storeOf([...BASE, other]);
    const seeds = buildCaseSeeds(store, []);
    const { [actorIdOf("principal", RS)]: role, [actorIdOf("session", K_S)]: session } = EXACT;
    const exact = { [actorIdOf("principal", RS)]: role, [actorIdOf("session", K_S)]: session } as typeof EXACT;
    const investigations = runPhaseA({ store, seeds, now: () => 0 }).cases;
    const record = decideCases(input([...BASE, other], { store, seeds: seeds.cases, investigations, exact })).cases[0];
    if (record === undefined) throw new Error("no case");
    expect(record.plan_request?.requests).toEqual([]);
    const shown = consoleCaseOf(record, {
      store,
      handles: new HandleTable({ rng: () => Math.random() }) as never,
      defend_on: true,
      plan: null,
      narrative: null,
      narrative_off: say`none`,
      dark_since: null,
    });
    expect(shown.response.state).toBe("preparing");
  });

  it("asks with no item for exactly the skips the verifier decides itself", async () => {
    const asks: string[] = [];
    for (const reason of NOT_SUGGESTED_REASONS) {
      const skipped = [{ actor_id: actorIdOf("principal", RS), reason }];
      if ((await asked({ ...r, requests: [], because: {}, not_suggested: skipped })).length > 0) asks.push(reason);
    }
    expect(asks).toEqual(["shared_role", "shared_role_unverified", "pod_by_keeper"]);
  });
});

describe("the step", () => {
  it("runs after the investigation and before render", () => {
    const names = STEP_REGISTRY.map((e) => e.name) as string[];
    expect(names).toEqual([...STEP_NAMES]);
    expect(names.indexOf("cases")).toBeGreaterThan(names.indexOf("investigate"));
    expect(names.indexOf("cases")).toBe(names.indexOf("render") - 1);
  });

  it("calls no model: it imports nothing from the agent, the model client or the planner", () => {
    const src = readFileSync(new URL("./cases.ts", import.meta.url), "utf8");
    const imports = [...src.matchAll(/from "([^"]+)"/g)].map((m) => m[1] ?? "");
    expect(imports.filter((s) => /\/(llm|agent|broker|intel\/plan)\//.test(s))).toEqual([]);
  });
});

// (wiring audit 2, A8): each run's cases persist, and the next run's cases step reads them as `prior`, so a case keeps
// its id, its merges and when it opened. Run through the production stages on the offline estate.
describe("the cases a run persists are the next run's prior", () => {
  const sha = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");

  it("two fixture runs: the second's prior holds the first's cases", async () => {
    // The story judges its own day one: the owner signed before anything the estate did.
    const estate = makeOfflineEstate({ signed: true });
    const first = await liveRun(estate, 1);
    expect(first.state).toBe("COMPLETE");
    const pointer = estate.bucket.getJson(stateKeys.casesCurrent(LIVE_INSTANCE)) as { run_id: string; sha256: string };
    expect(pointer.run_id).toBe(first.run_id);
    const key = stateKeys.runCases(LIVE_INSTANCE, first.run_id);
    const index = CaseIndex.parse(estate.bucket.getJson(key));
    expect(index.cases.length).toBeGreaterThan(0);
    expect(pointer.sha256).toBe(sha(estate.bucket.objects.get(key) as Uint8Array));

    // The prior is what the second run's ids come from: a case the first run says opened a day earlier still opened
    // then. (Without the prior the second run would date it from its own seeds.)
    const kept = index.cases[0] as (typeof index.cases)[number];
    const earlier = new Date(Date.parse(kept.opened_at) - 86_400_000).toISOString();
    const moved = {
      ...index,
      cases: index.cases.map((c) => (c.case_id === kept.case_id ? { ...c, opened_at: earlier } : c)),
    };
    estate.bucket.putJson(key, moved);
    estate.bucket.putJson(stateKeys.casesCurrent(LIVE_INSTANCE), {
      v: 1,
      run_id: first.run_id,
      sha256: sha(new Uint8Array(Buffer.from(canonicalJson(moved), "utf8"))),
    });
    estate.clock.advance(15 * 60 * 1000);
    const second = await liveRun(estate, 2, { again: true });
    expect(second.state).toBe("COMPLETE");
    const next = CaseIndex.parse(estate.bucket.getJson(stateKeys.runCases(LIVE_INSTANCE, second.run_id)));
    expect(next.cases.find((c) => c.case_id === kept.case_id)?.opened_at).toBe(earlier);
    expect((estate.bucket.getJson(stateKeys.casesCurrent(LIVE_INSTANCE)) as { run_id: string }).run_id).toBe(
      second.run_id,
    );
  }, 60_000);

  it("reads no prior from an index that is not the bytes its pointer names, and says so", async () => {
    const bucket = fakeBucket();
    const state = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: STATE_INSTANCE, log: silentLog });
    const run = "01J9Q7ZZZZZZZZZZZZZZZZZZZZ";
    const index = {
      v: 1,
      run_id: run,
      at: "2026-10-23T08:00:00.000Z",
      cases: [
        {
          case_id: "a".repeat(64),
          merged_from: [],
          opened_at: "2026-10-22T08:00:00.000Z",
          updated_at: "2026-10-23T08:00:00.000Z",
          seed_fingerprints: ["a".repeat(64)],
          status: "suspected",
          phase: "live",
          severity: "high",
          case_sha256: "b".repeat(64),
        },
      ],
    };
    const warn: string[] = [];
    const log = { warn: (event: string, f: { code?: string }) => warn.push(`${event}:${f.code}`) } as never;
    bucket.putJson(stateKeys.runCases(STATE_INSTANCE, run as never), index);
    const bytes = bucket.objects.get(stateKeys.runCases(STATE_INSTANCE, run as never)) as Uint8Array;
    bucket.putJson(stateKeys.casesCurrent(STATE_INSTANCE), { v: 1, run_id: run, sha256: sha(bytes) });
    expect(await priorCasesOf(state, { log })).toEqual([
      {
        case_id: "a".repeat(64),
        merged_from: [],
        opened_at: "2026-10-22T08:00:00.000Z",
        seed_fingerprints: ["a".repeat(64)],
      },
    ]);
    // Someone rewrites the index under the pointer: no prior, never their case set.
    bucket.putJson(stateKeys.runCases(STATE_INSTANCE, run as never), { ...index, cases: [] });
    expect(await priorCasesOf(state, { log })).toEqual([]);
    expect(warn).toEqual(["cases.prior_unread:CASES_PRIOR_UNREAD"]);
    // None yet is no prior and no warning.
    expect(
      await priorCasesOf(
        new StateStore({ s3: fakeBucket().client, bucket: BUCKET, instance_id: STATE_INSTANCE, log: silentLog }),
        { log },
      ),
    ).toEqual([]);
    expect(warn).toHaveLength(1);
  });
});

describe("jewel reach in the case ranking", () => {
  const seed = (id: string, sev: "high" | "critical") =>
    ({
      case_id: id,
      shape: {
        ember: false,
        lineage_depth: 0,
        mint_events: 0,
        jewel_reach: 0,
        max_severity: sev,
        has_new: true,
        lineage_keys: 0,
      },
    }) as unknown as CaseSeed;
  const A = "a".repeat(64) as never;
  const B = "b".repeat(64) as never;

  it("ranks a case with proven jewel reach above one without, ahead of raw severity, and names the reach on the shape", () => {
    const seeds = { cases: [seed(A, "critical"), seed(B, "high")], skipped: [] };
    const out = applyJewelReach(seeds, [{ case_id: B, reach: 2 }]);
    expect(out.cases.map((c) => [c.case_id, c.shape.jewel_reach])).toEqual([
      [B, 2],
      [A, 0],
    ]);
    // Without an answer for a case, it reaches nothing.
    expect(applyJewelReach(seeds, []).cases.map((c) => c.case_id)).toEqual([A, B]);
  });

  it("cuts at the limit after ranking with reach, and counts what it cut", () => {
    const many = Array.from({ length: 202 }, (_, i) => seed(String(i).padStart(64, "0"), "high"));
    const last = many[201]?.case_id as never;
    const out = applyJewelReach({ cases: many, skipped: [] }, [{ case_id: last, reach: 1 }]);
    expect(out.cases).toHaveLength(200);
    expect(out.cases[0]?.case_id).toBe(last);
    expect(out.skipped).toHaveLength(2);
  });

  it("the production seeds use the run's reach: runSeeds asks the graph once for every case it built", () => {
    const store = storeOf([]);
    const asked: unknown[] = [];
    const seeds = runSeeds(store, [], (cases) => {
      asked.push(cases);
      return new Map();
    });
    expect(seeds.cases).toEqual(buildCaseSeeds(store, []).cases);
    expect(asked).toHaveLength(1);
  });
});

// (wiring audit 2): the run's own exact-target reader, the Contain facts beside the board, and the locked Defend
// preview on an install where Defend is off, all through the production stages (buildStages).
describe("exact targets and the locked Defend preview on a fixture run", () => {
  // A side table's numbers are drawn until unused: a fixed draw would never end.
  const seq = () => {
    let n = 0;
    return () => {
      n += 1;
      return (n % 97) / 97;
    };
  };
  const ALICE_ARN = "arn:aws:iam::123456789012:user/alice";
  const proposals = (estate: ReturnType<typeof makeOfflineEstate>) =>
    [...estate.bucket.objects.keys()]
      .filter((k) => k.includes("/proposals/defend/"))
      .map((k) => estate.bucket.getJson(k) as { kind: string; request: CasePlanRequest });

  it("plan requests from a fixture run carry exact targets for a known principal, named by ARN with no pin", async () => {
    const { estate, attacked } = await attackedEstate();
    expect(attacked.state).toBe("COMPLETE");
    const items = proposals(estate).flatMap((p) => p.request.requests);
    const alice = items.find((i) => i.target.arn === ALICE_ARN);
    expect(alice).toMatchObject({
      target: { cloud: "aws", type: "iam.user", region: "global", account: "123456789012" },
    });
    // the verifier resolves the unique id with its own reads; the request names the ARN only, and its parser reads a
    // request target in request mode.
    expect(alice?.target).not.toHaveProperty("unique_id");
    expect(() => readTarget(alice?.target as never, "target", true)).not.toThrow();
    expect(() => readTarget(alice?.target as never)).toThrow();
  }, 120_000);

  it("hands Defend each open case as the case object the verifier plans from, named by the request's case version", async () => {
    const { estate } = await attackedEstate();
    const reqs = proposals(estate).map((p) => p.request);
    expect(reqs.length).toBeGreaterThan(0);
    const arns = new Set<string>();
    for (const r of reqs) {
      const key = [...estate.bucket.objects.keys()].find((k) => k.endsWith(`/proposals/cases/${r.case_sha256}.json`));
      expect(key, r.case_sha256).toBeDefined();
      // The stored bytes themselves, read with the verifier's own strict reader (canonical JSON only).
      const parsed = parseCaseForDefend(Buffer.from(estate.bucket.objects.get(key as string) ?? []).toString("utf8"));
      expect(parsed.ok).toBe(true);
      if (!parsed.ok) continue;
      expect(parsed.value).toMatchObject({ case_id: r.case_id, case_sha256: r.case_sha256 });
      // a principal is named by its ARN alone; the verifier pins its id with its own reads.
      for (const a of parsed.value.actors) {
        if (a.exact?.kind === "iam.user" || a.exact?.kind === "iam.role") {
          expect(a.exact.target).not.toHaveProperty("unique_id");
          arns.add(String(a.exact.target.arn));
        }
      }
    }
    expect(arns.has(ALICE_ARN)).toBe(true);
  }, 120_000);

  it("a free install's snapshot shows the locked preview of the plan Defend would run, and no Defend write happens", async () => {
    const { estate } = await attackedEstate();
    const read = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
    expect(read.ok).toBe(true);
    if (!read.ok) return;
    const previews = read.value.previews ?? [];
    expect(previews.length).toBeGreaterThan(0);
    for (const p of previews) {
      expect(p.signable).toBe(false);
      expect(read.value.cases.some((c) => c.case_id === p.case_id)).toBe(true);
      for (const s of p.steps) expect(s).toMatchObject({ dry_run: "not_run", check: "live_before_act" });
    }
    expect(previews.flatMap((p) => p.steps).some((s) => s.target.estate === ALICE_ARN)).toBe(true);
    // Defend off: no plan was built, nothing under defend/ or console/defend/ was written, and the case says why.
    expect(read.value.plans).toEqual([]);
    // (proposals/defend/ holds the scanner's case_plan proposals,: no authority, read by the verifier.)
    expect([...estate.bucket.objects.keys()].filter((k) => /^wardensec\/[^/]+\/(console\/)?defend\//.test(k))).toEqual(
      [],
    );
    const shown = read.value.cases.find((c) => c.case_id === previews[0]?.case_id);
    expect(shown?.response.scan).toEqual({ mode: "watch", at: read.value.at, preview: "built" });
  }, 120_000);

  it("writes the Contain facts beside the board: each offering finding's targets and cited trail event ids", async () => {
    const { estate, attacked } = await attackedEstate();
    const contain = RunContain.parse(estate.bucket.getJson(stateKeys.runContain(LIVE_INSTANCE, attacked.run_id)));
    const raw = estate.bucket.objects.get(stateKeys.findings(LIVE_INSTANCE, attacked.run_id)) as Uint8Array;
    const board = JSON.parse(gunzipSync(raw).toString("utf8")) as { report_hash: string; findings: Finding[] };
    expect(contain.report_hash).toBe(board.report_hash);
    const created = board.findings.find((f) => f.rule_id === "V-003" && f.title.startsWith("IAM role created"));
    const entry = contain.findings.find((x) => x.finding_id === created?.finding_id);
    expect(entry?.targets.some((t) => t.cloud === "aws" && t.type === "iam.role")).toBe(true);
    expect(entry?.trail_events.length).toBeGreaterThan(0);
    const listed = estate.bucket.getJson(stateKeys.objects(LIVE_INSTANCE, attacked.run_id)) as { key: string }[];
    expect(listed.some((o) => o.key === stateKeys.runContain(LIVE_INSTANCE, attacked.run_id))).toBe(true);
  }, 120_000);

  it("names no target from side-table text that does not hash back to what AWS wrote", () => {
    const keyed = (v: string) => createHash("sha256").update(`k${v}`).digest("hex").slice(0, 32) as KeyedHash;
    const handles = new HandleTable({ rng: seq() });
    const good = "arn:aws:iam::123456789012:user/alice";
    const p = handles.principal(good);
    const base = event();
    const e = { ...base, principal: { ...base.principal, type: "IAMUser", arn_h: keyed(good), handle: p } };
    const index = arnIndexOf({ evidence: [], events: [e as EventRecord], handles, keyed });
    expect(exactTargetsOf([e as EventRecord], index)[actorIdOf("principal", keyed(good))]).toMatchObject({
      kind: "iam.user",
      target: { arn: good },
    });
    // The same handle whose record claims another identity's hash: the text does not hash to it, so nothing.
    const forged = { ...e, principal: { ...e.principal, arn_h: keyed("arn:aws:iam::123456789012:user/bob") } };
    expect(
      exactTargetsOf(
        [forged as EventRecord],
        arnIndexOf({ evidence: [], events: [forged as EventRecord], handles, keyed }),
      ),
    ).toEqual({});
  });

  it("protects the root user, Wardensec-looking names and every principal a deploy path used", () => {
    const keyed = (v: string) => createHash("sha256").update(`k${v}`).digest("hex").slice(0, 32) as KeyedHash;
    const handles = new HandleTable({ rng: seq() });
    const mk = (arn: string, deployer = false) => {
      const base = event();
      return {
        ...base,
        principal: {
          ...base.principal,
          type: "IAMUser",
          arn_h: keyed(arn),
          handle: handles.principal(arn),
          is_deployer: deployer,
        },
      } as EventRecord;
    };
    const events = [
      mk("arn:aws:iam::123456789012:user/alice"),
      mk("arn:aws:iam::123456789012:user/wardensec-ops"),
      mk("arn:aws:iam::123456789012:user/pipeline", true),
    ];
    expect(protectedArnsOf(arnIndexOf({ evidence: [], events, handles, keyed }))).toEqual([
      "arn:aws:iam::123456789012:user/pipeline",
      "arn:aws:iam::123456789012:user/wardensec-ops",
    ]);
  });
});

// (wiring audit 2 A9): the cases step works out each case's blast radius through the run's IAM sessions.
describe("blast radius on a fixture run", () => {
  it.each(["snapshot", "prior"] as const)(
    "publishes verified cases when the %s read never settles",
    async (stalled) => {
      const { estate, attacked } = await attackedEstate();
      estate.clock.advance(3_600_000);
      const currentKey = stateKeys.casesCurrent(LIVE_INSTANCE);
      const snapshotKey = stateKeys.liveSnapshot(LIVE_INSTANCE);
      const pointer = estate.bucket.getJson(currentKey);
      const snapshot = estate.bucket.objects.get(snapshotKey);
      const previous = CaseIndex.parse(estate.bucket.getJson(stateKeys.runCases(LIVE_INSTANCE, attacked.run_id)));
      expect(previous.cases.filter((row) => row.status !== "closed")).toHaveLength(3);
      expect(pointer).toMatchObject({ run_id: attacked.run_id });
      const key = stalled === "prior" ? stateKeys.casesCurrent(LIVE_INSTANCE) : stateKeys.liveSnapshot(LIVE_INSTANCE);
      let signal: AbortSignal | undefined;
      let remaining = 0;
      let fallback = 0;
      let afterBlast = false;
      let unread = false;
      let decided = 0;
      const result = await liveRun(estate, 3, {
        again: true,
        around: (stages) => ({
          ...stages,
          cases: async (ctx, artifacts) => {
            const c = compositionOf(artifacts);
            if (!c.store) throw new Error("no case store");
            estate.clock.advance(25_000);
            const timeout = vi.spyOn(AbortSignal, "timeout");
            const original = c.store.getBytesWithEtag.bind(c.store);
            const sweep = vi.spyOn(c.store, "getBlastSweep");
            const get = vi.spyOn(c.store, "getBytesWithEtag").mockImplementation((k, limit, need, stop) => {
              if (k !== key) return original(k, limit, need, stop);
              signal = stop;
              afterBlast = sweep.mock.calls.length > 0;
              fallback = casesOf(c)?.cases.length ?? 0;
              // A stalled transport can ignore even the request's abort signal.
              return new Promise(() => undefined);
            });
            try {
              const out = await stages.cases(ctx, artifacts);
              remaining = ctx.deadline.remaining();
              expect(timeout).toHaveBeenCalledWith(1_000);
              unread = casesOf(c)?.prior_unread === true;
              decided = casesOf(c)?.cases.length ?? 0;
              return out;
            } finally {
              get.mockRestore();
              timeout.mockRestore();
              sweep.mockRestore();
            }
          },
        }),
      });
      expect(signal?.aborted).toBe(true);
      if (stalled === "snapshot") {
        // The earlier view is read before the simulator can spend the time it needs.
        expect(afterBlast).toBe(false);
        expect(fallback).toBeGreaterThan(0);
      }
      expect(unread).toBe(true);
      expect(remaining).toBeGreaterThan(0);
      expect(result.steps.find((step) => step.name === "cases")?.outcome).toBe("ok");
      expect(decided).toBeGreaterThan(0);
      const index = CaseIndex.parse(estate.bucket.getJson(stateKeys.runCases(LIVE_INSTANCE, result.run_id)));
      expect(index.cases.length).toBeGreaterThanOrEqual(decided);
      expect(index.prior_unread).toBe(true);
      expect(estate.bucket.getJson(currentKey)).toEqual(pointer);
      expect(estate.bucket.objects.get(snapshotKey)).toEqual(snapshot);
      // Scope recovers indexes whose ledger confirmation arrived late. This one must stay
      // historical even after the next run can verify the previous seal.
      if (stalled === "prior") {
        estate.clock.advance(3_600_000);
        let atNextDecision: unknown;
        const next = await liveRun(estate, 4, {
          again: true,
          around: (stages) => ({
            ...stages,
            cases: (ctx, artifacts) => {
              atNextDecision = estate.bucket.getJson(currentKey);
              return stages.cases(ctx, artifacts);
            },
          }),
        });
        expect(atNextDecision).toEqual(pointer);
        expect(estate.bucket.getJson(currentKey)).toMatchObject({ run_id: next.run_id });
      }
    },
  );

  it.each(["full", "log"] as const)(
    "publishes the %s case index when IAM outlasts its simulation budget",
    async (profile) => {
      const estate = makeOfflineEstate();
      await liveRun(estate, 1);
      estate.clock.advance(3_600_000);
      if (profile === "log") {
        await liveRun(estate, 2, { again: true, profile });
        estate.clock.advance(3_600_000);
      }
      estate.scenario.plants = true;
      estate.scenario.planted_at = new Date(estate.clock.now() - 30 * 60_000).toISOString();
      // Ignore cancellation deliberately. The caller must stop waiting even if the SDK never resolves.
      const send = vi.fn((_command: unknown, _options: { abortSignal: AbortSignal }) => new Promise(() => undefined));
      let decided = 0;
      let remaining = 0;
      const result = await liveRun(estate, 3, {
        again: true,
        ...(profile === "log" ? { profile } : {}),
        around: (stages) => ({
          ...stages,
          cases: async (ctx, artifacts) => {
            // Spend all but half a second of the blast allowance before starting the simulation.
            estate.clock.advance(25_500);
            const timeout = vi.spyOn(AbortSignal, "timeout");
            const client = vi.spyOn(ctx.clients, "client").mockReturnValue({ send } as never);
            try {
              const out = await stages.cases(ctx, artifacts);
              remaining = ctx.deadline.remaining();
              expect(timeout).toHaveBeenCalledWith(500);
              decided = casesOf(compositionOf(artifacts))?.cases.length ?? 0;
              return out;
            } finally {
              timeout.mockRestore();
              client.mockRestore();
            }
          },
        }),
      });
      expect(send).toHaveBeenCalledTimes(1);
      expect(send.mock.calls[0]?.[0]).toBeInstanceOf(SimulatePrincipalPolicyCommand);
      expect(send.mock.calls[0]?.[1].abortSignal.aborted).toBe(true);
      expect(remaining).toBeGreaterThan(0);
      expect(result.steps.find((step) => step.name === "cases")?.outcome).toBe("ok");
      expect(decided).toBeGreaterThan(0);
      const key = stateKeys.runCases({ instance_id: LIVE_INSTANCE, profile }, result.run_id);
      expect(CaseIndex.parse(estate.bucket.getJson(key)).cases.length).toBeGreaterThan(0);
    },
  );

  it("a case with a principal actor carries a blast radius from AWS's simulator, and the sweep's cache is kept", async () => {
    const before = simulatedPrincipals().length;
    const { estate } = await attackedEstate();
    const read = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
    if (!read.ok) throw new Error(read.path);
    const active = read.value.cases.find((c) => c.status === "active_attack");
    expect(active?.blast_radius.basis).toBe("simulator");
    expect(active?.blast_radius.missing.length).toBeGreaterThan(0);
    expect(simulatedPrincipals().slice(before)).toContain("arn:aws:iam::123456789012:user/alice");
    const sweep = SweepState.parse(estate.bucket.getJson(stateKeys.blastSweep(LIVE_INSTANCE)));
    expect(sweep.entries.some((e) => e.principal_arn === "arn:aws:iam::123456789012:user/alice" && e.ok)).toBe(true);
  }, 120_000);

  it("the case and its notice carry the radius the step worked out", () => {
    const base = decideCases(input(BASE));
    const active = base.cases.find((r) => r.case.status === "active_attack");
    expect(active).toBeDefined();
    const radius = {
      basis: "simulator" as const,
      jewels: [
        {
          jewel: "res-9",
          class: "audit_log" as const,
          how: { sim: "sim/0123456789abcdef" as const },
          certainty: "allowed" as const,
          actions: ["cloudtrail:StopLogging"],
        },
      ],
      principals_reachable: 0,
      complete: false,
      missing: ["resource_policies_not_evaluated" as const],
    };
    const out = decideCases(input(BASE, { blast: new Map([[active?.case.case_id as string, radius]]) }));
    const r = out.cases.find((x) => x.case.case_id === active?.case.case_id);
    expect(r?.case.blast_radius).toEqual(radius);
    // The radius is part of the case its hash and plan request bind.
    expect(r?.case_sha256).not.toBe(active?.case_sha256);
    const notice = out.notices.find((n) => n.case_id === r?.case.case_id);
    expect(
      caseNoticeText(caseNoticeFacts(r as never, notice as never, { mode: "defend", state: "preparing" })),
    ).toContain("What the attacker can reach: 1 protected resource.");
    expect(
      caseNoticeText(caseNoticeFacts(active as never, notice as never, { mode: "defend", state: "preparing" })),
    ).toContain("not checked yet");
  });
});

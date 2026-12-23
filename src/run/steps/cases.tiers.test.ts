import { describe, expect, it } from "vitest";
import { readSnapshot, say } from "../../console/model/cases.js";
import { restoreSnapshot } from "../../console/model/reach-storage.js";
import { groupCases } from "../../console/pages/cases.js";
import type { ExactTarget } from "../../defend/case-input.js";
import { actorIdOf } from "../../intel/actor.js";
import { EMPTY_SWEEP_CACHE, outcomeOf, planSimulation, type SimOutcome } from "../../intel/blast.js";
import { buildCaseSeeds } from "../../intel/cases.js";
import { buildEvidenceStore, type EvidenceStore, type EvidenceStoreInput } from "../../intel/store.js";
import { ACCOUNT, event, finding, RUN_ID } from "../../model/__fixtures__/samples.js";
import { SweepState } from "../../model/blast-sweep.js";
import type { EventRecord } from "../../model/event.js";
import type { EvidenceRecord } from "../../model/evidence.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../model/finding.js";
import { stateKeys } from "../../model/index.js";
import type { KeyedHash } from "../../model/primitives.js";
import { userTarget } from "../../verifier/testing/case-input.js";
import { simulatedPrincipals } from "../__fixtures__/estate.js";
import { attackedEstate, LIVE_INSTANCE } from "../__fixtures__/live-runs.js";
import { runFollowupPorts } from "../agents/ports.js";
import { caseBlastOf, jewelsOfRun, sweepCandidates } from "../blast-step.js";
import { consoleCaseOf } from "../live-snapshot.js";
import { type CasesInput, coverageSourcesOf, decideCases, reachesJewel } from "./cases.js";
import { runPhaseA } from "./investigate.js";

// The cases step reads privilege tiers. Admin and funds principals are jewels, the daily sweep
// plans admin-tier principals, severity's reach is computed from the radius, workload actors are built, and the agents'
// stored-events port answers the run's stored events.

const HUB = "123456789012";
const SVC_API = `arn:aws:iam::${HUB}:user/svc-api`;
const ALICE = `arn:aws:iam::${HUB}:user/alice`;

describe("privilege tiers on a real run", () => {
  it("the attacked estate's tiers name the admin user, its active case reaches it, and severity says so", async () => {
    const before = simulatedPrincipals().length;
    const { estate } = await attackedEstate();
    const read = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
    if (!read.ok) throw new Error(read.path);
    const key = stateKeys.liveSnapshot(LIVE_INSTANCE);
    const current = await restoreSnapshot(
      read.value,
      key,
      estate.bucket.metadata.get(key)?.reach,
      async (k) => estate.bucket.objects.get(k) ?? null,
    );
    const active = current.cases.find((c) => c.status === "active_attack");
    expect(active).toBeDefined();
    expect(active?.blast_radius.tested_count).toBeGreaterThan(0);
    // svc-api holds a hand-written *:* policy (the V-010 plant): an admin principal, so a jewel the simulator is asked
    // about, and alice's case (the key she minted on it) reaches it.
    const admin = active?.blast_radius.jewels.filter((j) => j.class === "admin_principal") ?? [];
    expect(admin.length).toBeGreaterThan(0);
    expect(admin.some((j) => j.certainty === "allowed")).toBe(true);
    expect(active?.severity.word).toBe("critical");
    // The sweep planned the admin-tier principal itself (not only as a random cover principal) and kept its answer.
    const asked = simulatedPrincipals().slice(before);
    expect(asked).toContain(SVC_API);
    expect(asked).toContain(ALICE);
    const sweep = SweepState.parse(estate.bucket.getJson(stateKeys.blastSweep(LIVE_INSTANCE)));
    expect(sweep.entries.some((e) => e.principal_arn === SVC_API && e.ok)).toBe(true);
  }, 120_000);
});

// ---- two equal cases, one of whose principals reaches an admin principal ----------------------------------------

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (c: string): KeyedHash => c.repeat(32) as KeyedHash;
const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + min * 60_000).toISOString();
const REGION = "us-east-1";
const UA = h("1");
const UB = h("2");
const XA = h("3");
const XB = h("4");
const KA = h("5");
const KB = h("6");
const W1 = h("7");
const W2 = h("8");
const ROLE = h("9");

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
      src: { ip_class: "tor_exit", ip_h: h("e") },
      ...over,
      principal: { ...base.principal, ...principal },
    }),
  ) as EventRecord;
}
const mint = (n: number, by: Partial<EventRecord["principal"]>, on: KeyedHash, child: KeyedHash, res: string) =>
  ev(
    n,
    0,
    {
      event_name: "CreateAccessKey",
      response_ref: { access_key_h: child },
      resources: [{ type: "AWS::IAM::User", arn_h: on, handle: res }],
    },
    by,
  );
const byA = { arn_h: UA, handle: "user-1", access_key_h: KA };
const byB = { arn_h: UB, handle: "user-2", access_key_h: KB };

function fnd(n: number, tids: string[], at: string): Finding {
  const fingerprint = fingerprintFor("V-004", 1, [`wr81-${n}`]);
  return {
    ...finding(),
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: "V-004",
    first_seen: at,
    last_seen: at,
    evidence: tids.map((ref) => ({ ref, fields: ["event_name"], ahash_at_eval: "a".repeat(64) })),
    // Below the case rows, so the row (and its reach) decides the case's severity, not the finding's floor.
    severity: { floor: "low", ceiling: "high", assigned: "medium", reasons: [] },
    facts: {},
  } as Finding;
}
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
function storeOf(events: EventRecord[], findings: Finding[]): EvidenceStore {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: T(200),
    horizon: T(190),
    evidence: [],
    events,
    findings,
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: {
      receipts: [RECEIPT],
      controls: [],
      regions_by_account: { [ACCOUNT]: [REGION] },
      clusters: [],
      activity: [{ account: ACCOUNT, region: REGION, read_from: T(-48 * 60), read_events: true, swept_keys_h: [] }],
    },
  } as EvidenceStoreInput);
}
function inputOf(store: EvidenceStore, exact: Record<string, ExactTarget>): CasesInput {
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
    exact,
    protected_arns: [],
  };
}

// The run's keyed hasher and side table, as jewelsOfRun reads them: the text hashes back to what AWS wrote.
const keyed = (s: string): string => {
  let x = 0;
  for (const c of s) x = (x * 31 + c.charCodeAt(0)) >>> 0;
  return x.toString(16).padStart(8, "0").repeat(4);
};
const BOSS = `arn:aws:iam::${ACCOUNT}:user/boss`;
const AYE = `arn:aws:iam::${ACCOUNT}:user/aye`;
const BEE = `arn:aws:iam::${ACCOUNT}:user/bee`;
const TEXT: Record<string, string> = { "user-9": BOSS, "user-1": AYE, "user-2": BEE };
const handles = {
  expand: (hd: string) => (TEXT[hd] === undefined ? undefined : ({ text: TEXT[hd], display: { text: hd } } as never)),
};
const userRecord = (hd: string): EvidenceRecord =>
  ({
    kind: "iam.user",
    asset_class: "identity",
    source: { account: ACCOUNT, region: "global" },
    resource: { handle: hd, stable_id_h: keyed(TEXT[hd] as string) },
    material: { Arn_h: keyed(TEXT[hd] as string), CreateDate: "2021-01-01T00:00:00Z" },
  }) as unknown as EvidenceRecord;
const INVENTORY = [userRecord("user-9"), userRecord("user-1"), userRecord("user-2")];
const TIERS = new Map<string, string>([
  [keyed(BOSS), "admin"],
  [keyed(AYE), "scoped"],
  [keyed(BEE), "scoped"],
]);
const tierOfHash = (x: string): string | undefined => TIERS.get(x);

/** The simulator as AWS answers it: aye may do every jewel action on boss; bee may do nothing. */
function answer(arn: string, jewels: Parameters<typeof planSimulation>[1]): SimOutcome {
  const plan = planSimulation(arn, jewels);
  const decisions = plan.requests.flatMap((r) =>
    r.actions.flatMap((action) =>
      r.resource_arns.map((resource) => ({
        action,
        resource,
        decision: arn === AYE ? "allowed" : "explicitDeny",
        missing_context: false,
      })),
    ),
  );
  return outcomeOf(plan, { ok: true, decisions, page_digests: ["p1"] }, T(190));
}

describe("an admin-reaching case ranks above an equal one that cannot reach a jewel", () => {
  it("the tiers make the admin user a jewel; the reaching case is more severe and listed first", async () => {
    const events = [mint(1, byA, XA, h("a"), "res-1"), mint(2, byB, XB, h("b"), "res-2")];
    const store = storeOf(events, [fnd(1, [events[0]?.tid as string], T(0)), fnd(2, [events[1]?.tid as string], T(0))]);
    const exact: Record<string, ExactTarget> = {
      [actorIdOf("principal", UA)]: { kind: "iam.user", target: userTarget("aye", ACCOUNT) },
      [actorIdOf("principal", UB)]: { kind: "iam.user", target: userTarget("bee", ACCOUNT) },
    };
    const input = inputOf(store, exact);
    const first = decideCases(input);
    expect(first.cases).toHaveLength(2);
    expect(new Set(first.cases.map((r) => r.case.severity)).size).toBe(1);

    const jewels = jewelsOfRun(INVENTORY, handles, keyed, tierOfHash);
    expect(jewels.map((j) => [j.arn, j.class])).toEqual([[BOSS, "admin_principal"]]);
    // The sweep's candidates carry each principal's tier, so planSweep takes the admin-tier ones.
    const arnOf = (r: EvidenceRecord) => TEXT[r.resource.handle] ?? null;
    expect(sweepCandidates(INVENTORY, arnOf, tierOfHash).find((c) => c.arn === BOSS)?.tier).toBe("admin");

    // Neither case is under attack, so each reads the sweep's cache only.
    const cache = { entries: [answer(AYE, jewels), answer(BEE, jewels)] };
    const out = await caseBlastOf({
      cases: first.cases.map((r) => r.case),
      exact,
      jewels,
      cache,
      now: T(195),
      simulate: () => Promise.reject(new Error("no targeted call for a case not under attack")),
      tierOf: (arn) => tierOfHash(keyed(arn)),
    });
    const decided = decideCases({ ...input, blast: out.radius, reach_tests: out.tests });
    // The access tests ride beside the case, never in it: the case and its hash are what they were without them.
    expect(decided.cases.map((r) => r.case_sha256)).toEqual(
      decideCases({ ...input, blast: out.radius }).cases.map((r) => r.case_sha256),
    );
    const byPrincipal = (u: KeyedHash) =>
      decided.cases.find((r) => r.case.actors.some((a) => a.actor_id === actorIdOf("principal", u)));
    const a = byPrincipal(UA);
    const b = byPrincipal(UB);
    expect(reachesJewel(a?.case.blast_radius ?? null)).toBe(true);
    expect(reachesJewel(b?.case.blast_radius ?? null)).toBe(false);
    expect(a?.case.blast_radius?.jewels[0]?.class).toBe("admin_principal");
    const rank = ["low", "medium", "high", "critical"];
    expect(rank.indexOf(a?.case.severity as string)).toBeGreaterThan(rank.indexOf(b?.case.severity as string));
    expect(a?.case.severity_because?.id).toMatch(/_reach$/);

    // The console's Cases list puts the reaching case first in its group.
    const cases = decided.cases.map((r) =>
      consoleCaseOf(r, {
        store,
        handles: handles as never,
        defend_on: false,
        plan: null,
        narrative: null,
        narrative_off: say`none`,
        dark_since: null,
      }),
    );
    const tests = (r: typeof a) => cases.find((c) => c.case_id === r?.case.case_id)?.blast_radius;
    expect(tests(a)).toMatchObject({ tested_count: 1, denied_count: 0 });
    expect(tests(b)).toMatchObject({ tested_count: 1, denied_count: 1 });
    const groups = groupCases({ at: T(200), cases } as never);
    const group = [...groups.active, ...groups.suspected];
    expect(group.map((c) => c.case_id)).toEqual([a?.case.case_id, b?.case.case_id]);

    // Defend on and no response fits the whole case: the words send the reader to a finding's own page, the
    // place a one-action plan is drafted, and never back to this case for a plan it does not offer.
    const on = consoleCaseOf({ ...(a as NonNullable<typeof a>), plan_request: null } as never, {
      store,
      handles: handles as never,
      defend_on: true,
      plan: null,
      narrative: null,
      narrative_off: say`none`,
      dark_since: null,
    });
    expect(on.response.state).toBe("nothing_to_suggest");
    const words = JSON.stringify(on.response.not_suggested);
    expect(words).toContain("that finding's own page plans it");
    expect(words).not.toContain("plan its response there");
  });

  it("keeps twenty of twenty-one administrators sharing a display name across accounts", () => {
    const event = mint(1, byA, XA, h("a"), "res-1");
    const store = storeOf([event], [fnd(1, [event.tid], T(0))]);
    const source = decideCases(inputOf(store, {})).cases[0];
    if (!source) throw new Error("Missing case");
    const arns = Array.from({ length: 21 }, (_, i) => `arn:aws:iam::${Number(ACCOUNT) + i}:role/Admin`);
    const radius = {
      basis: "tier_only" as const,
      complete: true,
      principals_reachable: 0,
      missing: [],
      jewels: arns.map((jewel) => ({
        jewel,
        class: "admin_principal" as const,
        certainty: "possible" as const,
        how: { tier: "admin" as const },
        actions: [],
      })),
    };
    const result = consoleCaseOf(
      { ...source, case: { ...source.case, blast_radius: radius } },
      {
        store,
        handles: {
          expand: (handle: string) =>
            arns.includes(handle)
              ? ({ kind: "principal", text: handle, display: { text: handle, truncated: false } } as never)
              : undefined,
        },
        defend_on: false,
        plan: null,
        narrative: null,
        narrative_off: say`none`,
        dark_since: null,
      },
    ).blast_radius;
    expect(result.jewels.map((row) => row.jewel.estate)).toEqual(Array(20).fill("Admin"));
    expect(result.hidden_count).toBe(1);
    expect(result.tested_count).toBeUndefined();
    expect(result.missing).toContainEqual(["Access was not tested because no simulator evaluation was available."]);
  });

  it("the radius no longer says an admin-tier principal is not in the sweep once the sweep has answered it", async () => {
    const events = [mint(1, byA, XA, h("a"), "res-1")];
    const store = storeOf(events, [fnd(1, [events[0]?.tid as string], T(0))]);
    const exact: Record<string, ExactTarget> = {
      [actorIdOf("principal", UA)]: { kind: "iam.user", target: userTarget("aye", ACCOUNT) },
    };
    const first = decideCases(inputOf(store, exact));
    const jewels = jewelsOfRun(INVENTORY, handles, keyed, tierOfHash);
    const unswept = await caseBlastOf({
      cases: first.cases.map((r) => r.case),
      exact,
      jewels,
      cache: EMPTY_SWEEP_CACHE,
      now: T(195),
      simulate: () => Promise.reject(new Error("unused")),
      tierOf: (arn) => tierOfHash(keyed(arn)),
    });
    expect([...unswept.radius.values()][0]?.missing).toContain("not_in_sweep_yet");
    const swept = await caseBlastOf({
      cases: first.cases.map((r) => r.case),
      exact,
      jewels,
      cache: { entries: [answer(AYE, jewels)] },
      now: T(195),
      simulate: () => Promise.reject(new Error("unused")),
      tierOf: (arn) => tierOfHash(keyed(arn)),
    });
    expect([...swept.radius.values()][0]?.missing).not.toContain("not_in_sweep_yet");
  });
});

describe("workload actors", () => {
  it("a lineage call that creates an instance or a pod identity association makes a workload actor of each", () => {
    const events = [
      mint(1, byA, XA, h("a"), "res-1"),
      ev(
        2,
        5,
        {
          event_source: "ec2.amazonaws.com",
          event_name: "RunInstances",
          lineage: { workload: "instance", passed_h: ROLE, workloads_h: [W1] },
        },
        byA,
      ),
      ev(
        3,
        6,
        {
          event_source: "eks.amazonaws.com",
          event_name: "CreatePodIdentityAssociation",
          lineage: { workload: "pod_identity", passed_h: ROLE, workloads_h: [W2] },
        },
        byA,
      ),
    ];
    const store = storeOf(events, [fnd(1, [events[0]?.tid as string], T(0))]);
    const out = decideCases(inputOf(store, {}));
    const actors = out.cases.flatMap((r) => r.case.actors);
    const wl = actors.filter((a) => a.kind === "workload");
    expect(wl.map((a) => a.actor_id).sort()).toEqual([actorIdOf("workload", W1), actorIdOf("workload", W2)].sort());
    for (const a of wl) {
      expect(a.entry).toBe("lineage");
      expect(a.role_in_case).toBe("child");
      expect(a.value).toMatch(/^work-[0-9]+$/);
    }
    // A failed create makes none.
    const failed = [events[0] as EventRecord, { ...(events[1] as EventRecord), error_code: "UnauthorizedOperation" }];
    const none = decideCases(inputOf(storeOf(failed, [fnd(1, [failed[0]?.tid as string], T(0))]), {}));
    expect(none.cases.flatMap((r) => r.case.actors).filter((a) => a.kind === "workload")).toEqual([]);
  });
});

describe("the agents' stored events", () => {
  it("the production port answers the run's stored events", () => {
    const stored = [event()];
    const ports = runFollowupPorts({
      ctx: { run: { home_region: "us-east-1" } } as never,
      hub: { account: HUB } as never,
      events: () => ({}) as never,
      keyed: (v) => v,
      stored: () => stored,
    });
    expect(ports.storedEvents()).toEqual(stored);
  });
});

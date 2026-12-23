import { describe, expect, it, vi } from "vitest";
import { rcpt, rec } from "../diff/__fixtures__/records.js";
import { createLogger } from "../log.js";
import { ACCOUNT, finding, KEY_ID } from "../model/__fixtures__/samples.js";
import { WardenConfig } from "../model/config.js";
import { type DeclaredGap, sha256Hex } from "../model/index.js";
import { ruleStatuses } from "../policy/shadow.js";
import { FIRST_RULEPACK, RULES, RULES_INTRODUCED_HERE, rulesShippedBy } from "../rules/index.js";
import { BUCKET, fakeBucket, INSTANCE, RUN_A, RUN_B, RUN_C, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import {
  declaredDelta,
  diffStage,
  firstRunRules,
  priorPack,
  ranUnder,
  readMeasureAsks,
  rulesSeen,
  selfPrincipals,
} from "./analyse.js";
import { type Composition, compositionOf, setComposition } from "./composition.js";
import { emptyArtifacts, type StepContext } from "./lifecycle.js";
import type { ScopePlan } from "./scope.js";
import { rulesSeenFor } from "./stages.js";

const MEMBER = "b".repeat(32);
const gap = (over: Partial<DeclaredGap>): DeclaredGap => ({
  code: "S3ControlUnrouted",
  subject: "account_pab",
  counted: 1,
  total: 1,
  members_hash: sha256Hex("account_pab"),
  ...over,
});
const s3 = (declared: DeclaredGap) =>
  rcpt({ collector: "s3", region: "us-west-2", status: "OK", declared: [declared] });

describe("measurement reads", () => {
  it("keeps a capped, empty listing unread instead of treating it as confirmed absent", async () => {
    const store = new StateStore({ s3: fakeBucket().client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    vi.spyOn(store, "listMeasureRequests").mockResolvedValue({ ids: [], truncated: true });
    const a = emptyArtifacts();
    a.plan = { hub_account: ACCOUNT, home_region: "us-west-2" } as unknown as ScopePlan;
    setComposition(a, {
      state: "COMPLETE",
      notes: [],
      store,
      authority: { state: { degraded: null } },
    } as unknown as Composition);
    const ctx = {
      run: { clock: { now: () => Date.parse("2026-10-20T08:00:00Z") } },
      signal: new AbortController().signal,
      deadline: { remaining: () => 10_000 },
    } as unknown as StepContext;
    await expect(readMeasureAsks(ctx, a)).resolves.toEqual({ asks: [], unread: true });
    expect(a.receipts[0]?.read_observations).toMatchObject([
      { subject: "measurement_requests", status: "unread", cause: "PaginationIncomplete" },
    ]);
    expect(compositionOf(a).state).toBe("PARTIAL");
  });

  it.each([
    ["throw", "TypeError"],
    ["reject", "UnknownError"],
    ["denial", "AccessDenied"],
    ["throttle", "ThrottlingException"],
    ["timeout", "TimeoutError"],
    ["deadline", "AbortError"],
  ])("keeps completed measurement requests after %s", async (kind, cause) => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const created = "2026-10-20T08:00:00.000Z";
    const stop = new AbortController();
    vi.spyOn(store, "listMeasureRequests").mockResolvedValue({ ids: [RUN_C, RUN_B, RUN_A], truncated: false });
    vi.spyOn(store, "getMeasureRequest").mockImplementation((id) => {
      if (id === RUN_B) {
        const error = Object.assign(new Error(kind), { name: cause === "UnknownError" ? "Error" : cause });
        if (kind === "throw") throw error;
        if (kind === "deadline") stop.abort(error);
        return Promise.reject(error);
      }
      return Promise.resolve({
        v: 1,
        kind: "measure",
        instance_id: INSTANCE,
        created,
        actor: "fixture",
        change: { id },
      });
    });
    const a = emptyArtifacts();
    a.plan = { hub_account: ACCOUNT, home_region: "us-west-2" } as unknown as ScopePlan;
    setComposition(a, {
      state: "COMPLETE",
      notes: [],
      store,
      authority: { state: { degraded: null } },
    } as unknown as Composition);
    const ctx = {
      run: { clock: { now: () => Date.parse(created), sleep: () => Promise.resolve() } },
      signal: stop.signal,
      deadline: { remaining: () => 10_000 },
    } as unknown as StepContext;
    await expect(readMeasureAsks(ctx, a)).resolves.toEqual({
      unread: true,
      asks: kind === "deadline" ? [{ id: RUN_C }] : [{ id: RUN_C }, { id: RUN_A }],
    });
    expect(a.receipts[0]).toMatchObject({
      status: "FAILED",
      read_observations: [
        {
          subject: `measurement_request/${RUN_B}`,
          status: "unread",
          cause,
          ...(kind === "denial" ? { denial: { permission: "s3:GetObject" } } : {}),
        },
      ],
    });
    expect(compositionOf(a).state).toBe("PARTIAL");
  });
});

describe("declaredDelta", () => {
  it("compares members only when both gaps were written the same way: a baseline gap without members beside one with them attests its count alone", () => {
    // The deployed build hashed the account id and wrote no members; this build hashes the subject's stable id
    // and names it. Same count, same read not made: nothing grew on upgrade day.
    const before = s3(gap({ members_hash: sha256Hex(ACCOUNT) }));
    const today = s3(gap({ members: [MEMBER] }));
    expect(declaredDelta([today], [before])).toEqual([]);
    // Both name their members and the hash moved at a constant count: the swap a cardinality check would miss.
    const named = s3(gap({ members_hash: sha256Hex("other"), members: [MEMBER] }));
    expect(declaredDelta([today], [named])).toEqual([
      expect.objectContaining({
        code: "COVERAGE_SCOPE_GREW",
        subject: "account_pab",
        facts: expect.objectContaining({ was: 1, now: 1, membership_changed: true }),
      }),
    ]);
    // A count that moved is growth whatever the members say.
    const grown = s3(gap({ counted: 1, total: 2, members: [MEMBER] }));
    const wider = s3(gap({ counted: 2, total: 2, members: [MEMBER, "c".repeat(32)] }));
    expect(declaredDelta([wider], [grown])).toEqual([
      expect.objectContaining({ facts: expect.objectContaining({ was: 1, now: 2, membership_changed: false }) }),
    ]);
  });

  it("two gaps without members still tell a constant-count member swap apart by hash", () => {
    // A writer that names no members hashes the same thing on both days: the hash is the only witness of a swap
    // at counted == total, and a collector omitting members must not lose it.
    const before = s3(gap({ counted: 2, total: 2, members_hash: sha256Hex("a,b") }));
    const same = s3(gap({ counted: 2, total: 2, members_hash: sha256Hex("a,b") }));
    const swapped = s3(gap({ counted: 2, total: 2, members_hash: sha256Hex("a,c") }));
    expect(declaredDelta([same], [before])).toEqual([]);
    expect(declaredDelta([swapped], [before])).toEqual([
      expect.objectContaining({
        code: "COVERAGE_SCOPE_GREW",
        facts: expect.objectContaining({ was: 2, now: 2, total: 2, membership_changed: true }),
      }),
    ]);
  });
});

// BASELINE row, per rule: which rules this install remembers running, and which are new today.
describe("rulesSeen and firstRunRules", () => {
  const of = (rule: string) => ({ ...finding(), rule_id: rule });

  it("remembers a rule from the manifest and from the board, and only a rule neither knows is new", () => {
    const seen = rulesSeen({ rules_seen: ["V-001", "V-010"] }, [of("V-002")]);
    expect([...seen].sort()).toEqual(["V-001", "V-002", "V-010"]);
    expect([...firstRunRules([of("V-010"), of("V-041")], seen)]).toEqual(["V-041"]);
  });

  it("a manifest written before the field falls back to the registry, not to the board", () => {
    // The upgrade day. The board holds a standing V-002 finding and nothing else, and V-002 is not the question:
    // every OTHER rule that has run here for months with nothing open holds no board row either. Reading the board
    // as the whole of "seen" made all of them first-run rules, and entered the genuinely new CRITICAL one of them
    // found today as pre-existing backlog, described to the reader as "the estate as it already was".
    const seen = rulesSeen(null, [of("V-002")]);
    const todays = RULES.map((r) => of(r.id));
    // RULES_INTRODUCED_HERE names the rules new since main only (rules/index.ts): V-011, V-020, V-019 and V-024, V-023
    // V-005, V-006, V-007, V-018, V-028, V-029, V-031, V-033, V-035, V-036, V-037, V-038, V-100, V-040, and the
    // vulnerability rules V-046 to V-050, and the baseline posture rule V-051.
    const introduced = [
      "V-005",
      "V-006",
      "V-007",
      "V-011",
      "V-018",
      "V-019",
      "V-020",
      "V-023",
      "V-024",
      "V-028",
      "V-029",
      "V-030",
      "V-031",
      "V-033",
      "V-035",
      "V-036",
      "V-037",
      "V-038",
      "V-040",
      "V-046",
      "V-047",
      "V-048",
      "V-049",
      "V-050",
      "V-051",
      "V-052",
      "V-100",
    ];
    expect([...firstRunRules(todays, seen)]).toEqual(introduced);
    for (const r of RULES) expect(seen.has(r.id), r.id).toBe(!introduced.includes(r.id));
  });

  it("the registry stand-in is only for a manifest with no rules_seen: once written, the manifest decides", () => {
    // A rule the registry has but the manifest does not is NEW there, because the manifest is the real history.
    const seen = rulesSeen({ rules_seen: ["V-001"] }, []);
    expect([...firstRunRules([of("V-002"), of("V-001")], seen)]).toEqual(["V-002"]);
  });

  it("every rule this build declares as new is a rule the registry actually has", () => {
    const ids = new Set<string>(RULES.map((r) => r.id));
    for (const id of RULES_INTRODUCED_HERE) expect(ids.has(id), id).toBe(true);
  });

  it("rules_seen only grows: what the baseline knew, what the engine evaluated, and today's findings", () => {
    const written = rulesSeenFor({ rules_seen: ["V-001"] }, { engine: { evaluated: ["V-010", "V-041"] } }, [
      of("V-002"),
    ]);
    expect(written).toEqual(["V-001", "V-002", "V-010", "V-041"]);
    // A rule that ran and found nothing is remembered, so it is not baselined the day it finds something.
    const next = rulesSeen({ rules_seen: written }, []);
    expect([...firstRunRules([of("V-041")], next)]).toEqual([]);
  });

  // The migration itself: a manifest with no `rules_seen`, and an established rule that has been quiet here for
  // months finding a CRITICAL for the first time today. Reading the board as the whole of "seen" would enter that
  // CRITICAL as pre-existing backlog and describe it to the reader as the estate as it already was.
  it("an established clean rule that first finds something during the migration is not a first run", () => {
    const quiet = RULES.map((r) => r.id).find((id) => !RULES_INTRODUCED_HERE.includes(id));
    expect(quiet).toBeDefined();
    const seen = rulesSeen(null, [of("V-002")]);
    const today = [{ ...of(quiet ?? ""), severity: { ...finding().severity, assigned: "critical" as const } }];
    expect([...firstRunRules(today, seen)]).toEqual([]);
    // And the day after: the manifest this run writes carries it, so the stand-in is never consulted again.
    const written = rulesSeenFor(null, { engine: { evaluated: [quiet ?? ""] } }, today);
    expect([...firstRunRules(today, rulesSeen({ rules_seen: written }, []))]).toEqual([]);
  });

  // The writer's own hole, and it only bites once the manifest exists: `rulesSeen` unions the baseline board in when
  // it READS, so a rule whose only trace is a board finding looks remembered for exactly as long as that finding
  // stays on the board. `rulesSeenFor` dropped it, so the memory lived in the board rather than in the manifest.
  it("keeps a rule the baseline board remembers, even when this run neither evaluates it nor finds anything of it", () => {
    // The board holds V-003's finding. This run does not evaluate V-003 — its pack is off — and emits nothing of it.
    const board = [of("V-003")];
    const written = rulesSeenFor({ rules_seen: ["V-001"] }, { engine: { evaluated: ["V-001"] } }, [of("V-001")], board);
    expect(written).toContain("V-003");
    // The day the board loses that finding too, the manifest is the only memory left — and it is the one that decides,
    // because `rules_seen` is now present and the registry stand-in is never read again.
    const later = rulesSeen({ rules_seen: written }, []);
    expect([...firstRunRules([of("V-003")], later)]).toEqual([]);
  });
});

// The wiring that turns the listing window on: the differ ages GuardDuty findings out only when the stage hands it a
// clock, and that clock is the run's start. The diff runs hours into the run; anchored there, a finding still
// inside the window its collector listed against would expire unweighed.
describe("diffStage over a windowed listing", () => {
  const region = "us-west-2";
  const STARTED = Date.parse("2026-10-01T06:00:00.000Z");
  const DIFF_AT = STARTED + 2 * 3_600_000;
  const hoursAgo = (h: number): string => new Date(STARTED - h * 3_600_000).toISOString();

  it("expires a finding against the run's start, not the diff's clock, and C4 passes", async () => {
    // 7 absent findings last updated 26 h before the start; one absent at 23 h: inside the window at the start,
    // outside it by the diff's clock.
    const updated = (i: number): string => (i < 7 ? hoursAgo(26) : i === 7 ? hoursAgo(23) : hoursAgo(1));
    const baseline = Array.from({ length: 26 }, (_, i) =>
      rec(
        "guardduty.finding",
        `finding-${i}`,
        { CreatedAt: hoursAgo(30) },
        { region, volatile: { Service: { Count: 1 }, UpdatedAt: updated(i) } },
      ),
    );
    const gdOk = rcpt({ collector: "guardduty", region, status: "OK", items: 18 });
    const a = emptyArtifacts();
    a.plan = { receipts: [], hub_account: ACCOUNT } as unknown as ScopePlan;
    a.evidence = baseline.slice(8);
    a.receipts = [gdOk];
    setComposition(a, {
      state: "COMPLETE",
      notes: [],
      baseline: { mode: "BASELINE", manifest: null, ok_scopes: "all" },
      baselineSnapshot: { evidence: baseline, events: [] },
      previousAggregates: null,
      rekey: undefined,
      policy: { keyring: { keyId: KEY_ID } },
    } as unknown as Composition);
    const ctx = {
      run: { started: new Date(STARTED).toISOString(), clock: { now: () => DIFF_AT } },
      log: createLogger({ level: "silent" }),
    } as unknown as StepContext;

    await diffStage()(ctx, a);

    expect(compositionOf(a).diff?.c4[0]?.result).toMatchObject({
      status: "PASS",
      observed: { kind: "guardduty.finding", baseline_items: 19, gone_items: 1, expired_items: 7 },
    });
    expect(a.receipts[0]?.status).toBe("OK");
  });
});

describe("selfPrincipals", () => {
  it("keys the namespace from the config's namespace, not the install id", () => {
    const config = WardenConfig.parse({
      instance_id: "6kk6vwgc",
      state: { bucket: `wardensec-state-${ACCOUNT}-abcdefgh` },
      admission: { managers: ["system:serviceaccount:gitops:application-controller"] },
    });
    const plan = { hub_account: ACCOUNT, accounts: [] } as unknown as ScopePlan;
    const keyed = (v: string) => `k(${v})` as never;
    const own = selfPrincipals({ config } as never, plan, keyed, "1");
    expect(own.self_namespace_h).toBe("k(wardensec)");
    expect(own.self_boundaries_h?.[keyed(`arn:aws:iam::${ACCOUNT}:role/Wardensec-Applier-Fuse`)]).toEqual([
      keyed(`arn:aws:iam::${ACCOUNT}:policy/Wardensec-Boundary-Applier-Fuse`),
    ]);
    // Each own role also keyed as the normaliser keys a CreateRole's name, so a change check knows it unjoined.
    expect(own.self_role_names_h).toContain(`k(role:${ACCOUNT}:Wardensec-Console)`);
    expect(own.self_role_names_h).toHaveLength(own.self_principals_h.length);
  });
});

// Shadow is for a rule new to an install that was already running: "new" is read against the rule pack the install's
// earlier manifest names, never against which rules its runs happened to evaluate.
describe("the pack an install ran under", () => {
  const DAY = 86_400_000;
  const NOW = "2026-11-10T09:00:00.000Z";
  const POLICY = { shadow_days: 7, precision_bar: 0.95, min_reviews: 3, overrides: {} };
  const ids = new Set(RULES.map((r) => r.id));
  const at = (days: number) => new Date(Date.parse(NOW) + days * DAY).toISOString();

  it("a change check remembers what the full run's chain ran, so a rule it never ran is not a first run", () => {
    const seen = rulesSeen({ rules_seen: ["V-002"] }, [], RULES, RULES_INTRODUCED_HERE, { rules_seen: ["V-051"] });
    expect([...firstRunRules([{ ...finding(), rule_id: "V-051" }], seen)]).toEqual([]);
  });

  it("the prior pack is this chain's, else the full run's chain's only when that run recorded its rules", () => {
    const own = { rulepack_version: "v0.1.0" };
    const judged = { rulepack_version: "v0.1.1", rules_status: {} };
    expect(priorPack(own, judged)).toBe(own);
    expect(priorPack(null, judged)).toBe(judged);
    expect(priorPack(null, { rulepack_version: "v0.1.1" })).toBeNull();
  });

  it("nothing ran here before: no pack; the first release's state names the rules it shipped", () => {
    expect(ranUnder(null)).toBeNull();
    expect(ranUnder({ rulepack_version: FIRST_RULEPACK })).toEqual(new Set([...ids].filter((id) => id !== "V-052")));
  });

  it("an install made on the first release shadows none of its rules on upgrade, evaluated there or not", () => {
    // The first release's state: its change checks evaluated only the event rules.
    const out = ruleStatuses({
      previous: {
        "V-002": {
          status: "live",
          since: at(-3),
          because: "bootstrap",
          fired: 0,
          reviewed: 0,
          marked_false: 0,
          precision: null,
        },
      },
      bootstrap: false,
      rulesSeen: rulesSeen({ rules_seen: ["V-002"] }, []),
      evaluated: ["V-002", "V-014", "V-014b", "V-051"],
      exempt: new Set(),
      marks: [],
      policy: POLICY,
      now: NOW,
      catalogue: { ids, ranUnder: ranUnder({ rulepack_version: FIRST_RULEPACK }) },
    });
    expect(
      Object.entries(out.statuses)
        .filter(([, s]) => s.status === "shadow")
        .map(([id]) => id),
    ).toEqual(["V-052"]);
  });

  it("a shipped rule of a pack the operator turns on later is live: it was in the catalogue the install ran under", () => {
    const out = ruleStatuses({
      previous: undefined,
      bootstrap: false,
      rulesSeen: new Set(["V-002"]),
      evaluated: ["V-020"],
      exempt: new Set(),
      marks: [],
      policy: POLICY,
      now: NOW,
      catalogue: { ids, ranUnder: ranUnder({ rulepack_version: FIRST_RULEPACK }) },
    });
    expect(out.statuses["V-020"]).toMatchObject({ status: "live", because: "seen" });
  });

  it("a rule a later pack added shadows on the upgrade for shadow_days, then promotes", () => {
    // A build whose pack adds V-051 over the first release's.
    const later = rulesShippedBy("v0.1.1", RULES, { "V-051": "v0.1.1" });
    const before = rulesShippedBy(FIRST_RULEPACK, RULES, { "V-051": "v0.1.1" });
    const run = (now: string, previous: Parameters<typeof ruleStatuses>[0]["previous"]) =>
      ruleStatuses({
        previous,
        bootstrap: false,
        rulesSeen: new Set(["V-002"]),
        evaluated: ["V-002", "V-014"],
        exempt: new Set(),
        marks: [],
        policy: POLICY,
        now,
        catalogue: { ids: later, ranUnder: before },
      });
    const upgrade = run(NOW, undefined);
    expect(
      Object.entries(upgrade.statuses)
        .filter(([, s]) => s.status === "shadow")
        .map(([id]) => id),
    ).toEqual(["V-051"]);
    expect(upgrade.statuses["V-051"]).toMatchObject({ because: "introduced", since: NOW });
    expect(upgrade.statuses["V-014"]).toMatchObject({ status: "live" });
    expect(run(at(6), upgrade.statuses).statuses["V-051"]).toMatchObject({ status: "shadow" });
    expect(run(at(7), upgrade.statuses).statuses["V-051"]).toMatchObject({ status: "live", because: "promoted" });
  });
});

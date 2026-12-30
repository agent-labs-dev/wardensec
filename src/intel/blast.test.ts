import { describe, expect, it } from "vitest";
import { JEWEL_CLASSES as CONSOLE_JEWEL_CLASSES } from "../console/model/cases.js";
import {
  BLAST_GAPS,
  blastRadius,
  EMPTY_SWEEP_CACHE,
  MAX_CALLS_PER_PRINCIPAL,
  MAX_SWEEP_PRINCIPALS,
  outcomeOf,
  planSimulation,
  planSweep,
  reachTests,
  readPairs,
  type SimOutcome,
  SWEEP_CACHE_MAX,
  sweepCacheGet,
  sweepCachePut,
  sweepDue,
  targetedPrincipals,
} from "./blast.js";
import {
  codeDefaultClass,
  codeDefaultJewels,
  JEWEL_ACTIONS,
  JEWEL_CLASSES,
  JEWEL_KINDS,
  type Jewel,
  kindOfAction,
  kindOfArn,
  MAX_CASE_PRINCIPALS,
  MAX_SIM_ACTIONS,
  MAX_SIM_RESOURCES,
} from "./jewel-actions.js";

const A = "111111111111";
const B = "222222222222";
const role = (name: string, acct = A) => `arn:aws:iam::${acct}:role/${name}`;
const KEY = `arn:aws:kms:eu-west-1:${A}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
const TRAIL = `arn:aws:cloudtrail:eu-west-1:${A}:trail/org-trail`;
const BUCKET = "arn:aws:s3:::audit-logs-111";
const ADMIN = role("ci-admin");
const NOW = "2026-10-22T12:00:00.000Z";

let n = 0;
const jewel = (arn: string, cls: Jewel["class"], account = A): Jewel => ({
  arn,
  kind: kindOfArn(arn) as Jewel["kind"],
  class: cls,
  account,
  handle: `res-${++n}`,
});

function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}

describe("JEWEL_ACTIONS and the code-default jewels", () => {
  it("is a closed set of about forty distinct actions, each naming the one kind it acts on", () => {
    expect(JEWEL_ACTIONS.length).toBeGreaterThanOrEqual(30);
    expect(JEWEL_ACTIONS.length).toBeLessThanOrEqual(MAX_SIM_ACTIONS);
    expect(new Set(JEWEL_ACTIONS.map((a) => a.action)).size).toBe(JEWEL_ACTIONS.length);
    for (const a of JEWEL_ACTIONS) {
      expect(a.action).toMatch(/^[a-z0-9-]+:[A-Za-z0-9]+$/);
      expect(JEWEL_KINDS).toContain(a.on);
      expect(kindOfAction(a.action)).toBe(a.on);
    }
    for (const must of ["kms:Sign", "kms:Decrypt", "secretsmanager:GetSecretValue", "s3:GetObject"])
      expect(kindOfAction(must)).toBeDefined();
    for (const must of ["iam:CreateAccessKey", "iam:PassRole", "sts:AssumeRole", "cloudtrail:StopLogging"])
      expect(kindOfAction(must)).toBeDefined();
    expect(kindOfAction("eks:AccessKubernetesApi")).toBe("cluster");
    // Never the custom-policy simulator, nor any write the product could be asked to make.
    expect(kindOfAction("iam:SimulateCustomPolicy")).toBeUndefined();
  });

  it("names the same jewel classes the case page renders", () => {
    expect([...JEWEL_CLASSES]).toEqual([...CONSOLE_JEWEL_CLASSES]);
  });

  it("reads a resource's kind from its exact ARN and refuses anything else", () => {
    expect(kindOfArn(KEY)).toBe("kms_key");
    expect(kindOfArn(TRAIL)).toBe("trail");
    expect(kindOfArn(BUCKET)).toBe("s3_bucket");
    expect(kindOfArn(`${BUCKET}/*`)).toBe("s3_object");
    expect(kindOfArn(ADMIN)).toBe("role");
    expect(kindOfArn(`arn:aws:iam::${A}:user/ops/alice`)).toBe("user");
    expect(kindOfArn(`arn:aws:iam::${A}:saml-provider/corp`)).toBe("idp");
    expect(kindOfArn(`arn:aws:logs:eu-west-1:${A}:log-group:/aws/cloudtrail/org:*`)).toBe("log_group");
    expect(kindOfArn(`arn:aws:eks:eu-west-1:${A}:cluster/prod`)).toBe("cluster");
    expect(kindOfArn(`arn:aws:rds:eu-west-1:${A}:db:ledger`)).toBe("db_instance");
    expect(kindOfArn(`arn:aws:rds:eu-west-1:${A}:cluster:ledger`)).toBe("db_cluster");
    for (const bad of [
      `arn:aws:sts::${A}:assumed-role/ci-admin/session`,
      `${KEY} `,
      `arn:aws:iam::${A}:role/x"y`,
      "arn:aws:s3:::Bad_Bucket",
      `arn:aws:kms:eu-west-1:${A}:alias/x`,
      "*",
      "",
    ])
      expect(kindOfArn(bad), bad).toBeNull();
  });

  it("makes jewels from code alone: admin and funds principals, signing and trail keys, audit logs, identity providers", () => {
    const facts = [
      { arn: ADMIN, account: A, handle: "user-1", tier: "admin" },
      { arn: role("payments"), account: A, handle: "user-2", tier: "funds" },
      { arn: role("app"), account: A, handle: "user-3", tier: "data" },
      { arn: KEY, account: A, handle: "res-1", asset_class: "signing_key" as const },
      { arn: `arn:aws:kms:eu-west-1:${A}:key/aaaa`, account: A, handle: "res-2", org_trail_key: true },
      { arn: `arn:aws:kms:eu-west-1:${A}:key/bbbb`, account: A, handle: "res-3" },
      { arn: TRAIL, account: A, handle: "res-4" },
      { arn: BUCKET, account: A, handle: "res-5", asset_class: "audit_log" as const },
      { arn: "arn:aws:s3:::plain-bucket", account: A, handle: "res-6" },
      { arn: `arn:aws:secretsmanager:eu-west-1:${A}:secret:db-AbCdEf`, account: A, handle: "res-7" },
      { arn: `arn:aws:iam::${A}:oidc-provider/token.actions.example`, account: A, handle: "res-8" },
      { arn: `arn:aws:rds:eu-west-1:${A}:db:ledger`, account: A, handle: "res-9", asset_class: "prod_db" as const },
    ];
    const got = codeDefaultJewels(facts).map((j) => [j.handle, j.class]);
    expect(got).toEqual([
      ["user-2", "funds"],
      ["res-1", "signing_key"],
      // Within a class, ARN order.
      ["res-8", "admin_principal"],
      ["user-1", "admin_principal"],
      ["res-4", "audit_log"],
      ["res-2", "audit_log"],
      ["res-5", "audit_log"],
      ["res-9", "data"],
    ]);
    // Plain principals and plain secrets stay off by default; a keeper's mark adds them, never this.
    expect(codeDefaultClass(facts[2] as never)).toBeNull();
    expect(codeDefaultClass(facts[9] as never)).toBeNull();
  });
});

describe("the simulator's requests", () => {
  it("asks only about jewels in the principal's own account and lists the rest as a gap", () => {
    const plan = planSimulation(ADMIN, [jewel(KEY, "signing_key"), jewel(role("x", B), "admin_principal", B)]);
    expect(plan.requests).toHaveLength(1);
    expect(plan.requests[0]?.resource_arns).toEqual([KEY]);
    expect(plan.gaps).toEqual(["cross_account_jewels", "resource_policies_not_evaluated"]);
  });

  it("sends only the actions that apply to the resources of each call, at most ten resources, at most four calls", () => {
    const keys = Array.from({ length: 60 }, (_, i) =>
      jewel(`${KEY.slice(0, -4)}${String(i).padStart(4, "0")}`, "signing_key"),
    );
    const plan = planSimulation(ADMIN, [jewel(BUCKET, "audit_log"), ...keys]);
    expect(plan.requests).toHaveLength(MAX_CALLS_PER_PRINCIPAL);
    expect(plan.gaps).toContain("too_many_jewels");
    const first = plan.requests[0];
    // A bucket is asked about itself and its objects, never split across calls.
    expect(first?.resource_arns.slice(0, 2)).toEqual([BUCKET, `${BUCKET}/*`]);
    expect(first?.actions).toEqual(
      JEWEL_ACTIONS.filter((a) => ["kms_key", "s3_bucket", "s3_object"].includes(a.on)).map((a) => a.action),
    );
    for (const r of plan.requests) {
      expect(r.resource_arns.length).toBeLessThanOrEqual(MAX_SIM_RESOURCES);
      expect(r.actions.length).toBeLessThanOrEqual(MAX_SIM_ACTIONS);
      expect(r.principal_arn).toBe(ADMIN);
    }
    expect(plan.requests[1]?.actions).toEqual(JEWEL_ACTIONS.filter((a) => a.on === "kms_key").map((a) => a.action));
  });

  it("never sends a session, a group or anything that is not a role or user ARN", () => {
    for (const p of [`arn:aws:sts::${A}:assumed-role/ci-admin/s`, `arn:aws:iam::${A}:group/admins`, "AROAEXAMPLE"]) {
      const plan = planSimulation(p, [jewel(KEY, "signing_key")]);
      expect(plan.requests).toEqual([]);
      expect(plan.gaps).toEqual(["principal_not_simulable"]);
    }
  });

  it("asks every principal of an account the same thing but for the principal (property: no tip-off in the shape)", () => {
    const pool = [KEY, TRAIL, BUCKET, ADMIN, role("payments"), `arn:aws:eks:eu-west-1:${A}:cluster/prod`];
    for (let seed = 1; seed <= 200; seed++) {
      const r = rng(seed);
      const jewels = pool.filter(() => r() < 0.6).map((arn) => jewel(arn, "audit_log"));
      const strip = (p: string) => planSimulation(p, jewels).requests.map((q) => ({ ...q, principal_arn: "" }));
      expect(strip(role("suspect"))).toEqual(strip(role("bystander")));
      // The principal itself stays in the question, so leaving it out cannot single anyone out.
      expect(strip(ADMIN)).toEqual(strip(role("bystander")));
    }
  });

  it("reads a pair only when the action and the resource are of one kind, asked about, and not the principal itself", () => {
    const plan = planSimulation(ADMIN, [
      jewel(KEY, "signing_key"),
      jewel(BUCKET, "audit_log"),
      jewel(ADMIN, "admin_principal"),
    ]);
    const read = readPairs(plan, [
      { action: "kms:Sign", resource: KEY, decision: "allowed", missing_context: false },
      // `Resource: "*"` makes AWS say allowed for kms:Decrypt on a bucket: not reach.
      { action: "kms:Decrypt", resource: BUCKET, decision: "allowed", missing_context: false },
      { action: "s3:GetObject", resource: `${BUCKET}/*`, decision: "allowed", missing_context: true },
      { action: "s3:PutBucketPolicy", resource: BUCKET, decision: "implicitDeny", missing_context: false },
      { action: "cloudtrail:StopLogging", resource: BUCKET, decision: "explicitDeny", missing_context: false },
      { action: "sts:AssumeRole", resource: ADMIN, decision: "allowed", missing_context: false },
      {
        action: "kms:Sign",
        resource: `arn:aws:kms:eu-west-1:${A}:key/never-asked`,
        decision: "allowed",
        missing_context: false,
      },
      { action: "iam:SimulateCustomPolicy", resource: KEY, decision: "allowed", missing_context: false },
    ]);
    expect(read.pairs).toEqual([
      { action: "kms:Sign", resource: KEY, decision: "allowed" },
      { action: "s3:GetObject", resource: `${BUCKET}/*`, decision: "possible" },
    ]);
    expect(read.missing_context).toBe(true);
  });
});

describe("a denial that rests on context the simulator was not given", () => {
  const key = jewel(KEY, "signing_key");
  const plan = planSimulation(role("a"), [key]);
  const answer = (decision: string, missing_context: boolean) => [
    { action: "kms:Sign", resource: KEY, decision, missing_context },
  ];
  const input = (decision: string, missing_context: boolean) => ({
    principals: [{ arn: role("a") }],
    jewels: [key],
    answers: [outcomeOf(plan, { ok: true, decisions: answer(decision, missing_context), page_digests: ["d"] }, NOW)],
    now: NOW,
  });

  it("is possible reach with the gap named, never a denial", () => {
    expect(readPairs(plan, answer("implicitDeny", true))).toMatchObject({
      pairs: [{ action: "kms:Sign", resource: KEY, decision: "possible" }],
      missing_context: true,
    });
    expect(reachTests(input("implicitDeny", true))).toMatchObject({ tested: 1, denied: 0 });
    expect(blastRadius(input("implicitDeny", true))).toMatchObject({
      jewels: [{ certainty: "possible" }],
      complete: false,
      missing: expect.arrayContaining(["missing_context"]),
    });
  });

  it("stays a denial when a policy denies outright, or when nothing was missing", () => {
    for (const [decision, missing] of [
      ["explicitDeny", true],
      ["implicitDeny", false],
    ] as const) {
      expect(readPairs(plan, answer(decision, missing))).toMatchObject({ pairs: [], missing_context: false });
      expect(reachTests(input(decision, missing))).toMatchObject({ tested: 1, denied: 1 });
    }
  });
});

describe("the daily uniform sweep", () => {
  const candidates = [
    { arn: ADMIN, tier: "admin" },
    { arn: role("payments"), tier: "funds" },
    { arn: role("fresh"), tier: "scoped", created_at: "2026-10-20T00:00:00.000Z" },
    { arn: role("old"), tier: "scoped", created_at: "2026-01-01T00:00:00.000Z" },
    { arn: role("plain"), tier: "data" },
    { arn: `arn:aws:sts::${A}:assumed-role/ci-admin/s`, tier: "admin" },
  ];

  it("when due, sweeps admin- and funds-tier and new principals, plus the cover principals, in ARN order", () => {
    const plan = planSweep({
      candidates,
      now: NOW,
      due: true,
      cover: [role("cover-1"), role("cover-2"), role("cover-3")],
    });
    expect(plan.principals).toEqual(
      [ADMIN, role("payments"), role("fresh"), role("cover-1"), role("cover-2"), role("cover-3")].sort(),
    );
    expect(plan.left_out).toBe(0);
  });

  it("between sweeps rides only the cover principals", () => {
    expect(planSweep({ candidates, now: NOW, due: false, cover: [role("cover-1")] }).principals).toEqual([
      role("cover-1"),
    ]);
    expect(sweepDue(null, NOW)).toBe(true);
    expect(sweepDue("2026-10-21T13:00:00.000Z", NOW)).toBe(false);
    expect(sweepDue("2026-10-21T12:00:00.000Z", NOW)).toBe(true);
    // A clock that went backwards never stops the sweep.
    expect(sweepDue("2026-10-23T12:00:00.000Z", NOW)).toBe(true);
  });

  it("caps a sweep and counts what it left out, admins first", () => {
    const many = Array.from({ length: MAX_SWEEP_PRINCIPALS + 5 }, (_, i) => ({ arn: role(`r${i}`), tier: "funds" }));
    const plan = planSweep({ candidates: [...many, { arn: ADMIN, tier: "admin" }], now: NOW, due: true, cover: [] });
    expect(plan.principals).toHaveLength(MAX_SWEEP_PRINCIPALS);
    expect(plan.principals).toContain(ADMIN);
    expect(plan.left_out).toBe(6);
  });

  const outcome = (arn: string, at: string, ok = true): SimOutcome => ({
    principal_arn: arn,
    at,
    ok,
    sim_ref: ok ? "sim/0123456789abcdef" : null,
    pairs: [],
    checked: [],
    gaps: ok ? ["resource_policies_not_evaluated"] : ["simulator_unavailable"],
  });

  it("keeps the newest good answer, never lets a failure replace it, and forgets answers older than two days", () => {
    let c = sweepCachePut(EMPTY_SWEEP_CACHE, [outcome(ADMIN, "2026-10-21T12:00:00.000Z")], NOW);
    c = sweepCachePut(c, [outcome(ADMIN, "2026-10-22T11:00:00.000Z", false)], NOW);
    expect(sweepCacheGet(c, ADMIN, NOW)?.at).toBe("2026-10-21T12:00:00.000Z");
    c = sweepCachePut(c, [outcome(ADMIN, "2026-10-20T00:00:00.000Z")], NOW);
    expect(sweepCacheGet(c, ADMIN, NOW)?.at).toBe("2026-10-21T12:00:00.000Z");
    expect(c.entries).toHaveLength(1);
    expect(sweepCacheGet(c, ADMIN, "2026-10-23T12:00:00.001Z")).toBeUndefined();
    // Plain data: it round-trips through JSON, so the run keeps it between ticks as it is.
    expect(sweepCacheGet(JSON.parse(JSON.stringify(c)), ADMIN, NOW)?.at).toBe("2026-10-21T12:00:00.000Z");
  });

  // The cache lives in run state between ticks; it must forget stale and deleted principals, stay
  // bounded, and let a failure replace an answer that is not usable.
  it("drops stale entries, bounds its size, and lets a failure replace a stale good answer", () => {
    let c = sweepCachePut(EMPTY_SWEEP_CACHE, [outcome(ADMIN, "2026-10-20T11:00:00.000Z")], "2026-10-20T14:00:00.000Z");
    // Two days and an hour on, the good answer is stale: a failure replaces it, so the gap reads simulator_unavailable.
    c = sweepCachePut(c, [outcome(ADMIN, "2026-10-22T11:00:00.000Z", false)], NOW);
    expect(c.entries.map((e) => [e.at, e.ok])).toEqual([["2026-10-22T11:00:00.000Z", false]]);
    expect(blastRadius({ principals: [{ arn: ADMIN }], jewels: [], answers: c.entries, now: NOW }).missing).toContain(
      "simulator_unavailable",
    );
    // A deleted principal's entry is forgotten once stale, with nothing new for it.
    const gone = sweepCachePut(
      EMPTY_SWEEP_CACHE,
      [outcome(role("gone"), "2026-10-19T00:00:00.000Z")],
      "2026-10-19T00:00:00.000Z",
    );
    expect(sweepCachePut(gone, [], NOW).entries).toEqual([]);
    // A year of daily churn stays bounded, newest first.
    let big = EMPTY_SWEEP_CACHE;
    for (let d = 0; d < 20; d++) {
      const at = new Date(Date.parse(NOW) - (20 - d) * 3_600_000).toISOString();
      big = sweepCachePut(
        big,
        Array.from({ length: 300 }, (_, i) => outcome(role(`ci-${d}-${i}`), at)),
        NOW,
      );
    }
    expect(big.entries.length).toBe(SWEEP_CACHE_MAX);
    expect(big.entries.some((e) => e.principal_arn === role("ci-19-0"))).toBe(true);
    expect(big.entries.some((e) => e.principal_arn === role("ci-0-0"))).toBe(false);
  });

  it("makes targeted calls only for an active attack, at most six principals (property: no other status ever does)", () => {
    const cache = sweepCachePut(EMPTY_SWEEP_CACHE, [outcome(role("swept"), "2026-10-22T11:30:00.000Z")], NOW);
    const statuses = ["suspected", "contained", "closed"] as const;
    for (let seed = 1; seed <= 300; seed++) {
      const r = rng(seed);
      const ps = Array.from({ length: 1 + Math.floor(r() * 10) }, (_, i) => role(`p${seed}-${i}`));
      const s = statuses[Math.floor(r() * statuses.length)] as (typeof statuses)[number];
      expect(targetedPrincipals(s, ps, cache, NOW)).toEqual([]);
      expect(targetedPrincipals("active_attack", ps, cache, NOW).length).toBeLessThanOrEqual(MAX_CASE_PRINCIPALS);
    }
    // A fresh sweep answer is used, not called again; a session ARN is never sent.
    expect(
      targetedPrincipals("active_attack", [role("swept"), ADMIN, `arn:aws:sts::${A}:assumed-role/x/y`], cache, NOW),
    ).toEqual([ADMIN]);
  });
});

describe("the blast radius", () => {
  const key = jewel(KEY, "signing_key");
  const trail = jewel(TRAIL, "audit_log");
  const bucket = jewel(BUCKET, "audit_log");
  const admin = jewel(ADMIN, "admin_principal");
  const jewels = [key, admin, trail, bucket];
  const sim = (arn: string, pairs: SimOutcome["pairs"]): SimOutcome => ({
    principal_arn: arn,
    at: NOW,
    ok: true,
    sim_ref: "sim/aaaaaaaaaaaaaaaa",
    pairs,
    checked: jewels.map((j) => j.arn),
    gaps: ["resource_policies_not_evaluated"],
  });

  it("from the simulator: each jewel names its simulation and actions, and the scope gap is said, never complete", () => {
    const actor = role("leaked");
    const b = blastRadius({
      principals: [{ arn: actor, tier: "data" }],
      jewels,
      now: NOW,
      answers: [
        sim(actor, [
          { action: "kms:Sign", resource: KEY, decision: "allowed" },
          { action: "sts:AssumeRole", resource: ADMIN, decision: "allowed" },
          { action: "s3:GetObject", resource: `${BUCKET}/*`, decision: "possible" },
        ]),
        // Another principal's answer never counts for this one.
        sim(role("other"), [{ action: "cloudtrail:StopLogging", resource: TRAIL, decision: "allowed" }]),
      ],
    });
    expect(b.basis).toBe("simulator");
    expect(b.complete).toBe(false);
    expect(b.missing).toEqual(["resource_policies_not_evaluated"]);
    expect(b.principals_reachable).toBe(1);
    expect(b.jewels).toEqual([
      {
        jewel: key.handle,
        class: "signing_key",
        how: { sim: "sim/aaaaaaaaaaaaaaaa" },
        certainty: "allowed",
        actions: ["kms:Sign"],
      },
      {
        jewel: admin.handle,
        class: "admin_principal",
        how: { sim: "sim/aaaaaaaaaaaaaaaa" },
        certainty: "allowed",
        actions: ["sts:AssumeRole"],
      },
      {
        jewel: bucket.handle,
        class: "audit_log",
        how: { sim: "sim/aaaaaaaaaaaaaaaa" },
        certainty: "possible",
        actions: ["s3:GetObject"],
      },
    ]);
  });

  it("falls back to tier_only, says why, and never claims more than possible, when a principal has no answer", () => {
    const b = blastRadius({
      principals: [
        { arn: role("leaked"), tier: "data" },
        { arn: role("new-admin"), tier: "admin" },
      ],
      jewels,
      now: NOW,
      answers: [sim(role("leaked"), [{ action: "kms:Sign", resource: KEY, decision: "allowed" }])],
    });
    expect(b.basis).toBe("tier_only");
    expect(b.complete).toBe(false);
    expect(b.missing).toEqual(["not_in_sweep_yet", "resource_policies_not_evaluated"]);
    const byHandle = new Map(b.jewels.map((j) => [j.jewel, j]));
    expect(byHandle.get(key.handle)?.certainty).toBe("allowed");
    expect(byHandle.get(trail.handle)).toMatchObject({ certainty: "possible", how: { tier: "admin" } });
    for (const j of b.jewels) if ("tier" in j.how) expect(j.certainty).toBe("possible");
  });

  it("says simulator_unavailable when the simulator refused, and gives no reach to an unremarkable tier", () => {
    const failed: SimOutcome = { ...sim(role("x"), []), ok: false, sim_ref: null, gaps: ["simulator_unavailable"] };
    const b = blastRadius({ principals: [{ arn: role("x"), tier: "scoped" }], jewels, now: NOW, answers: [failed] });
    expect(b).toMatchObject({ basis: "tier_only", jewels: [], complete: false, missing: ["simulator_unavailable"] });
  });

  it("ignores a sweep answer older than two days", () => {
    const old = {
      ...sim(role("x"), [{ action: "kms:Sign", resource: KEY, decision: "allowed" as const }]),
      at: "2026-10-19T00:00:00.000Z",
    };
    const b = blastRadius({ principals: [{ arn: role("x") }], jewels, now: NOW, answers: [old] });
    expect(b).toMatchObject({ basis: "tier_only", jewels: [], missing: ["not_in_sweep_yet"] });
  });

  it("names its reference from the requests and the responses, and turns a refused run into simulator_unavailable", () => {
    const plan = planSimulation(ADMIN, [key]);
    const decisions = [{ action: "kms:Sign", resource: KEY, decision: "allowed", missing_context: false }];
    const a = outcomeOf(plan, { ok: true, decisions, page_digests: ["d1"] }, NOW);
    expect(a).toMatchObject({ ok: true, pairs: [{ action: "kms:Sign", resource: KEY, decision: "allowed" }] });
    expect(a.sim_ref).toMatch(/^sim\/[0-9a-f]{16}$/);
    expect(outcomeOf(plan, { ok: true, decisions, page_digests: ["d2"] }, NOW).sim_ref).not.toBe(a.sim_ref);
    expect(outcomeOf(plan, { ok: false, decisions: [], page_digests: [] }, NOW)).toMatchObject({
      ok: false,
      sim_ref: null,
      gaps: ["resource_policies_not_evaluated", "simulator_unavailable"],
    });
  });

  it("caps a case at six principals and says so", () => {
    const ps = Array.from({ length: 8 }, (_, i) => ({ arn: role(`p${i}`) }));
    // Only the first six count: the seventh's reach is not in the radius.
    const answers = ps.map((p, i) =>
      sim(p.arn, i === 6 ? [{ action: "cloudtrail:StopLogging", resource: TRAIL, decision: "allowed" }] : []),
    );
    const b = blastRadius({ principals: ps, jewels, now: NOW, answers });
    expect(b.jewels).toEqual([]);
    expect(MAX_CASE_PRINCIPALS).toBe(6);
    expect(b.missing).toContain("too_many_principals");
  });

  it("upgrades to the graph's proven paths when an index answers, and is complete only then", () => {
    const b = blastRadius({
      principals: [{ arn: role("leaked") }],
      jewels,
      now: NOW,
      answers: [],
      graph: { [role("leaked")]: { complete: true, paths: [{ jewel_arn: TRAIL, path: "path/p1" }] } },
    });
    expect(b).toMatchObject({ basis: "graph", complete: true, missing: [] });
    expect(b.jewels).toEqual([
      { jewel: trail.handle, class: "audit_log", how: { path: "path/p1" }, certainty: "allowed", actions: [] },
    ]);
    const partial = blastRadius({
      principals: [{ arn: role("leaked") }],
      jewels,
      now: NOW,
      answers: [],
      graph: { [role("someone-else")]: { complete: true, paths: [] } },
    });
    expect(partial.basis).toBe("tier_only");
  });

  it("uses only closed gap codes", () => {
    const b = blastRadius({ principals: [{ arn: "AROA" }], jewels, now: NOW, answers: [] });
    for (const g of b.missing) expect(BLAST_GAPS).toContain(g);
    expect(b.missing).toEqual(["principal_not_simulable"]);
  });
});

describe("reachTests", () => {
  const key = jewel(KEY, "signing_key");
  const trail = jewel(TRAIL, "audit_log");
  const bucket = jewel(BUCKET, "data");
  const run = (principal: string, allowed: readonly string[], resources = [KEY, TRAIL, `${BUCKET}/*`]) =>
    outcomeOf(
      planSimulation(principal, [key, trail, bucket]),
      {
        ok: true,
        decisions: resources.map((resource) => ({
          action:
            kindOfArn(resource) === "s3_object"
              ? "s3:GetObject"
              : resource === TRAIL
                ? "cloudtrail:StopLogging"
                : "kms:Sign",
          resource,
          decision: allowed.includes(resource) ? "allowed" : "implicitDeny",
          missing_context: false,
        })),
        page_digests: ["d"],
      },
      NOW,
    );

  it("counts every jewel asked about, denied ones included, across the case's actors", () => {
    const answers = [run(role("a"), [KEY]), run(role("b"), [`${BUCKET}/*`])];
    const input = {
      principals: [{ arn: role("a") }, { arn: role("b") }],
      jewels: [key, trail, bucket],
      answers,
      now: NOW,
    };
    expect(reachTests(input)).toMatchObject({ tested: 6, denied: 4 });
    expect(blastRadius(input).jewels).toHaveLength(2);
    expect(reachTests({ ...input, answers: [run(role("a"), [], [])] })).toBeNull();
  });

  it("keeps one principal’s graph path separate from another principal’s denial, and is null when the simulator answered for no actor", () => {
    const answers = [run(role("a"), [])];
    const graph = { [role("g")]: { complete: true, paths: [{ jewel_arn: KEY, path: "path/1" as const }] } };
    const input = {
      principals: [{ arn: role("a") }, { arn: role("g") }],
      jewels: [key, trail, bucket],
      answers,
      now: NOW,
      graph,
    };
    expect(reachTests(input)).toMatchObject({ tested: 3, denied: 3 });
    expect(reachTests({ principals: [{ arn: role("c") }], jewels: [key], answers: [], now: NOW })).toBeNull();
  });
});

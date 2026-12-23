import { describe, expect, it, vi } from "vitest";
import { FLOORS } from "../../authority/kernel/classes.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { HOUR, MIN } from "../../testing/authority-ledger.js";
import { drill, sealed } from "./__fixtures__/drill-runs.js";
import { DrillAuthority, DrillWorld, healthyFacts, renderFor } from "./__fixtures__/drill-world.js";
import { orderFor, PRODUCTION_MINIMUMS, type PreflightFacts, preflight, timingFromRecords } from "./preflight.js";
import { DRILL_REFUSALS, type DrillRefusalCode, DrillRefused } from "./refusals.js";
import type { Rendered } from "./render.js";
import { assertPublishable, buildStatement } from "./statement.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Every refusal, each reached by the state that should cause it, and each with one plain sentence that says what to
// do. The last test checks that no code went untested.

const seen = new Set<DrillRefusalCode>();

/** An install with both orders and this run's order signed, at `minutes` after the window opens. */
function install(
  o: { t1?: boolean; t2?: Record<string, unknown>; defend?: boolean; order?: Record<string, unknown> } = {},
) {
  const a = new DrillAuthority(o.defend ?? true);
  if (o.defend !== false) {
    if (o.t1 !== false) a.signStanding("T1-fresh-key");
    if (o.t2 !== undefined || o.t1 !== false) a.signStanding("T2-fresh-identity", (o.t2 ?? {}) as never);
  }
  const r = renderFor(a);
  const placed = o.order === null ? null : a.signOrder(r, (o.order ?? {}) as never);
  return { a, r, placed, open: Date.parse(r.order.not_before) + 10 * MIN };
}

function codes(f: PreflightFacts, r: Rendered): DrillRefusalCode[] {
  const p = preflight(f, r);
  const out = p.ok ? [] : p.refusals.map((x) => x.code);
  for (const c of out) seen.add(c);
  return out;
}

async function refusedWith(work: Promise<unknown>): Promise<DrillRefusalCode[]> {
  const e = await work.then(
    () => null,
    (x: unknown) => x,
  );
  expect(e).toBeInstanceOf(DrillRefused);
  const out = (e as DrillRefused).refusals.map((x) => x.code);
  for (const c of out) seen.add(c);
  return out;
}

describe("preflight", () => {
  it("passes a healthy install, production timing", () => {
    const { a, r, open } = install();
    a.waitLock();
    const p = preflight(healthyFacts(a, open), r);
    expect(p.ok).toBe(true);
    if (p.ok) {
      expect(p.timing).toBe("production");
      expect(p.orders.map((o) => o.id)).toEqual(["T1-fresh-key", "T2-fresh-identity"]);
    }
  });

  it("no_order: nothing signed, or the order still in its lock", () => {
    const { a, r, open } = install({ order: null as never });
    a.waitLock();
    expect(codes(healthyFacts(a, open), r)).toEqual(["no_order"]);
    const b = install();
    expect(codes(healthyFacts(b.a, b.a.L.t + HOUR), b.r)).toContain("no_order");
  });

  it("window_not_open: before the window and after it", () => {
    const { a, r, open } = install();
    a.waitLock();
    expect(codes(healthyFacts(a, open - 20 * MIN), r)).toEqual(["window_not_open"]);
    expect(codes(healthyFacts(a, Date.parse(r.order.expires) + MIN), r)).toEqual(["window_not_open"]);
  });

  it("order_ended: a keeper ended the order", () => {
    const { a, r, open, placed } = install();
    a.waitLock();
    a.sign("proof.end", { ref: { seq: placed?.seq as number, body_sha256: placed?.body_sha256 as string } });
    expect(codes(healthyFacts(a, open), r)).toEqual(["order_ended"]);
  });

  it("order_sealed: an order that already sealed a statement is never run again", () => {
    const { a, r, open, placed } = install();
    a.waitLock();
    const ref = { seq: placed?.seq as number, body_sha256: placed?.body_sha256 as string };
    a.sign("proof.seal", { ref, statement_sha256: "c".repeat(64) });
    expect(a.state(open).proof_records.orders[0]?.sealed).toBe("c".repeat(64));
    expect(codes(healthyFacts(a, open), r)).toEqual(["order_sealed"]);
  });

  it("order_repeat: two applied orders for one run id are refused, whichever the gate would pick", () => {
    const { a, r, open } = install();
    a.waitLock();
    const f = healthyFacts(a, open);
    const one = f.state.proof_records.orders[0];
    if (one === undefined) throw new Error("no order");
    const two = { ...one, body_sha256: "d".repeat(64) };
    const state = { ...f.state, proof_records: { ...f.state.proof_records, orders: [one, two] } };
    expect(codes({ ...f, state }, r)).toEqual(["order_repeat"]);
    expect(orderFor(state.proof_records, r.order.run_id)).toMatchObject({ code: "order_repeat" });
  });

  it("export_stale: a ledger export older than five minutes", () => {
    const { a, r, open } = install();
    a.waitLock();
    expect(codes(healthyFacts(a, open, { state_read_ms: open - 6 * MIN }), r)).toEqual(["export_stale"]);
    expect(preflight(healthyFacts(a, open, { state_read_ms: open - 4 * MIN }), r).ok).toBe(true);
  });

  it("hashes_differ: the signed pack is not this script", () => {
    const { a, r, open } = install({ order: { pack_sha256: "0".repeat(64) } });
    a.waitLock();
    expect(codes(healthyFacts(a, open), r)).toEqual(["hashes_differ"]);
  });

  it("order_differs: the signed order names another ceiling", () => {
    const { a, r, open } = install({ order: { ceiling_usd_cents: 200 } });
    a.waitLock();
    expect(codes(healthyFacts(a, open), r)).toEqual(["order_differs"]);
  });

  it("policy_check_failed: a caller policy that could write outside the path", () => {
    const { a, r, open } = install();
    a.waitLock();
    const caller = {
      ...r.policies.caller,
      Statement: r.policies.caller.Statement.filter((s) => !/^Deny/.test(s.Sid ?? "")),
    };
    const loose = {
      ...r,
      policies: {
        ...r.policies,
        caller: {
          ...caller,
          Statement: [...caller.Statement, { Effect: "Allow" as const, Action: "iam:*", Resource: "*" }],
        },
      },
    };
    expect(codes(healthyFacts(a, open), loose)).toEqual(["policy_check_failed"]);
  });

  it("defend_orders_not_in_force: only the fresh-identity order is signed; detection only passes", () => {
    const { a, r, open } = install({ t1: false, t2: {} });
    a.waitLock();
    expect(codes(healthyFacts(a, open), r)).toEqual(["defend_orders_not_in_force"]);
    expect(preflight(healthyFacts(a, open, { mode: "detection_only" }), r).ok).toBe(true);
  });

  it("defend_off_asked_contained: Defend off and containment asked for", () => {
    const { a, r, open } = install({ defend: false });
    a.waitLock();
    expect(codes(healthyFacts(a, open), r)).toEqual(["defend_off_asked_contained"]);
    const p = preflight(healthyFacts(a, open, { mode: "detection_only" }), r);
    expect(p.ok && p.defend_on).toBe(false);
  });

  it("creator_history_missing, _stale and _disagrees", () => {
    const { a, r, open } = install();
    a.waitLock();
    expect(codes(healthyFacts(a, open, { creator_history: null }), r)).toEqual(["creator_history_missing"]);
    expect(
      codes(healthyFacts(a, open, { creator_history: { started_ms: open - 7 * HOUR, disagrees: false } }), r),
    ).toEqual(["creator_history_stale"]);
    expect(codes(healthyFacts(a, open, { creator_history: { started_ms: open - HOUR, disagrees: true } }), r)).toEqual([
      "creator_history_disagrees",
    ]);
  });

  it("path_excluded: the fresh-identity order excludes the drill's root path", () => {
    const { a, r, open } = install({ t2: { exclude: { principals: [], paths: ["/wd-drill/"] } } });
    a.waitLock();
    expect(codes(healthyFacts(a, open), r)).toEqual(["path_excluded"]);
  });

  it("activations_low, iam_quota_low, lane_stalled, verifier_stale, launcher_not_role", () => {
    const { a, r, open } = install();
    a.waitLock();
    expect(codes(healthyFacts(a, open, { activations_left_hour: 30 }), r)).toEqual(["activations_low"]);
    expect(
      codes(healthyFacts(a, open, { iam_summary: { Users: 4945, UsersQuota: 5000, Roles: 1, RolesQuota: 1000 } }), r),
    ).toEqual(["iam_quota_low"]);
    expect(codes(healthyFacts(a, open, { lane_stalled: true }), r)).toEqual(["lane_stalled"]);
    expect(codes(healthyFacts(a, open, { verifier_heartbeat_age_s: null }), r)).toEqual(["verifier_stale"]);
    expect(codes(healthyFacts(a, open, { caller_identity_arn: "arn:aws:iam::111122223333:user/bob" }), r)).toEqual([
      "launcher_not_role",
    ]);
  });

  it("launcher_not_planned: a session of another role, or of the launcher's name in another account", () => {
    const { a, r, open } = install();
    a.waitLock();
    const other = "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_ReadOnly_0123456789abcdef/person";
    expect(codes(healthyFacts(a, open, { caller_identity_arn: other }), r)).toEqual(["launcher_not_planned"]);
    const elsewhere = "arn:aws:sts::444455556666:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/person";
    expect(codes(healthyFacts(a, open, { caller_identity_arn: elsewhere }), r)).toEqual(["launcher_not_planned"]);
    // The plan's launcher carries a path; STS names its sessions without it.
    expect(r.input.launcher_role_arn).toMatch(/:role\/aws-reserved\/sso\.amazonaws\.com\//);
    expect(preflight(healthyFacts(a, open), r).ok).toBe(true);
  });

  it("drill_live and drill_leftovers", () => {
    const { a, r, open } = install();
    const other = renderFor(a, { run: "zz11yy22" });
    a.signOrder(other);
    a.waitLock();
    expect(codes(healthyFacts(a, open), r)).toEqual(["drill_live"]);
    expect(
      codes(healthyFacts(a, open, { leftovers: { objects: ["wd-drill-aa11bb22-u00"], stacks: [] } }), r),
    ).toContain("drill_leftovers");
  });

  it("returns every refusal at once", () => {
    const { a, r, open } = install();
    a.waitLock();
    expect(
      codes(healthyFacts(a, open, { lane_stalled: true, activations_left_hour: 0, creator_history: null }), r),
    ).toEqual(["creator_history_missing", "activations_low", "lane_stalled"]);
  });

  it("works the timing out from the records: a lock or a hold shorter than production's reads as test timing", () => {
    const { a, r, open, placed } = install();
    a.waitLock();
    const f = healthyFacts(a, open);
    const p = preflight(f, r);
    if (!p.ok) throw new Error("refused");
    const hashes = [placed?.body_sha256 as string, ...p.orders.map((o) => o.body_sha256)];
    expect(timingFromRecords(f.state, hashes)).toEqual({ timing: "production", why: [] });
    // The proof.order's decision as a rig records it: in effect two minutes after its signatures were complete.
    const shortLock = (st: FoldState, h: string): FoldState => ({
      ...st,
      decisions: st.decisions.map((d) =>
        d.body_sha256 === h && d.active_ms !== null ? { ...d, effective_at: d.active_ms + 120_000 } : d,
      ),
    });
    for (const h of hashes) {
      const st = shortLock(f.state, h);
      expect(timingFromRecords(st, hashes).timing, h).toBe("rig");
      const q = preflight({ ...f, state: st }, r);
      expect(q.ok && q.timing).toBe("rig");
    }
    // A critical act held a minute, as a signed setting would say if the kernel let it.
    const held = { ...f.state, policy: { ...f.state.policy, "assurance.critical_hold": 60 } };
    expect(timingFromRecords(held, hashes).why).toEqual(["a critical act is held 60 s"]);
    // A record the ledger does not hold is never production.
    expect(timingFromRecords(f.state, ["0".repeat(64)]).timing).toBe("rig");
  });

  it("pins the production minimums to the shipped floors", () => {
    expect(PRODUCTION_MINIMUMS.order_lock_s).toBe(FLOORS.locks["defend.order"].min_s);
    expect(PRODUCTION_MINIMUMS.order_solo_lock_s).toBe(FLOORS.locks["defend.order"].solo_lock_s);
    expect(PRODUCTION_MINIMUMS.act_hold_s).toBe(FLOORS.holds["defend.act.critical"].min_s);
    expect(PRODUCTION_MINIMUMS.act_hold_s).toBe(FLOORS.assurance.critical_hold.min_s);
    expect(PRODUCTION_MINIMUMS.act_hold_s).toBe(FLOORS.holds["defend.act.solo_keeper"].min_s);
  });
});

describe("during a run", () => {
  it("stack_unexpected, stack_failed, caller_acted_on", async () => {
    expect(await refusedWith(drill({ defend: "on", stack_extra: true }))).toEqual(["stack_unexpected"]);
    expect(await refusedWith(drill({ defend: "on", stack_fails: true }))).toEqual(["stack_failed"]);
    expect(await refusedWith(drill({ defend: "on", caller_quarantined_at_create: true }))).toEqual(["caller_acted_on"]);
  });

  it("decoy_trust_differs: a decoy role read back with another trust stops the moves and is deleted", async () => {
    const made: string[] = [];
    const { DrillAuthority, renderFor } = await import("./__fixtures__/drill-world.js");
    const a = new DrillAuthority(true);
    a.signStanding("T1-fresh-key");
    a.signStanding("T2-fresh-identity");
    const r = renderFor(a);
    a.signOrder(r);
    a.waitLock();
    const w = new DrillWorld(r, { defend: "on", decoy_trust_altered: true }, Date.parse(r.order.not_before) + 10 * MIN);
    const { runDrill } = await import("./run.js");
    expect(
      await refusedWith(
        runDrill(w, {
          rendered: r,
          mode: "contain",
          gate: async () => preflight(healthyFacts(a, w.t), r),
          live: async () => a.state(w.t).proof_records,
          journal: { stack: () => undefined, call: (c) => made.push(c.move) },
        }),
      ),
    ).toEqual(["decoy_trust_differs"]);
    expect(w.roles.has(r.names.decoyRole(0))).toBe(false);
    expect(made.at(-1)).toBe("role-00");
    expect(made.length).toBeLessThan(45);
  });

  it("run_incomplete: a decoy IAM would not make, for a reason that is not the company's control", async () => {
    expect(await refusedWith(drill({ defend: "on", fail_user: 4 }))).toEqual(["run_incomplete"]);
  });

  it("record_unread: CloudTrail could not be read", async () => {
    expect(await refusedWith(drill({ defend: "on", trail_unread: true }))).toEqual(["record_unread"]);
  });

  it("order_ended after the export: the live read before the first move stops it, and the caller makes no call", async () => {
    const { a, r, open, placed } = install();
    a.waitLock();
    const exported = a.state(open);
    a.sign("proof.end", { ref: { seq: placed?.seq as number, body_sha256: placed?.body_sha256 as string } });
    const w = new DrillWorld(r, { defend: "on" }, open);
    const { runDrill } = await import("./run.js");
    // The export still shows the order open, so the launch gate passes on it.
    const gate = async () => preflight({ ...healthyFacts(a, w.t, { mode: "detection_only" }), state: exported }, r);
    expect((await gate()).ok).toBe(true);
    const err = await runDrill(w, {
      rendered: r,
      mode: "detection_only",
      gate,
      live: async () => a.state(w.t).proof_records,
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DrillRefused);
    expect((err as DrillRefused).refusals.map((x) => x.code)).toEqual(["order_ended"]);
    for (const x of (err as DrillRefused).refusals) seen.add(x.code);
    expect(
      w.trailLog.filter((e) => e.userIdentity?.sessionContext?.sourceIdentity === r.names.source_identity),
    ).toEqual([]);
  });

  it("order_ended during the moves: the next live read stops them", async () => {
    const { a, r, open, placed } = install();
    a.waitLock();
    const w = new DrillWorld(r, { defend: "on" }, open);
    const { runDrill } = await import("./run.js");
    const made: string[] = [];
    let reads = 0;
    const err = await runDrill(w, {
      rendered: r,
      mode: "contain",
      gate: async () => preflight(healthyFacts(a, w.t), r),
      live: () => {
        reads += 1;
        // Signed as the moves start, in force fifteen seconds later: mid-moves.
        if (reads === 1) {
          a.state(w.t);
          const ref = { seq: placed?.seq as number, body_sha256: placed?.body_sha256 as string };
          a.sign("proof.end", { ref }, w.t + 15_000);
        }
        return Promise.resolve(a.state(w.t).proof_records);
      },
      journal: { stack: () => undefined, call: (c) => made.push(c.move) },
    }).catch((e: unknown) => e);
    expect((err as DrillRefused).refusals.map((x) => x.code)).toEqual(["order_ended"]);
    expect(made.length).toBeGreaterThan(0);
    expect(made.length).toBeLessThan(45);
  });

  it("order_unread: a live read of the order that fails stops the moves before the first", async () => {
    const { a, r, open } = install();
    a.waitLock();
    const w = new DrillWorld(r, { defend: "on" }, open);
    const { runDrill } = await import("./run.js");
    const live = async () => Promise.reject(new Error("AccessDenied"));
    expect(
      await refusedWith(
        runDrill(w, { rendered: r, mode: "contain", gate: async () => preflight(healthyFacts(a, w.t), r), live }),
      ),
    ).toEqual(["order_unread"]);
  });

  it("makes nothing in IAM when the gate refuses at launch", async () => {
    const { a, r, open } = install({ order: null as never });
    a.waitLock();
    const w = new DrillWorld(r, { defend: "on" }, open);
    const { runDrill } = await import("./run.js");
    expect(
      await refusedWith(
        runDrill(w, {
          rendered: r,
          mode: "contain",
          gate: async () => preflight(healthyFacts(a, w.t), r),
          live: async () => a.state(w.t).proof_records,
        }),
      ),
    ).toEqual(["no_order"]);
    expect(w.trailLog).toEqual([]);
    expect(w.roles.has(r.names.caller_role)).toBe(false);
  });
});

describe("at the seal", () => {
  it("cleanup_waiting: Warden's acts still in force", async () => {
    const d = await drill({ defend: "on" });
    const c = await d.clean();
    expect(c.state).toBe("waiting");
    const e = (() => {
      try {
        buildStatement(d.m, c, {
          domain: "example.com",
          release: { version: "0.4.0-alpha.4", release_txt_sha256: "a".repeat(64) },
          hosting: "eks",
          order: d.view,
          defend_orders: [],
          coverage: { accounts_watched: 1, accounts_in_org: 1, regions: 1, trail_ok: true },
          open_findings: { critical: 0, high: 0, medium: 0, low: 0 },
          issued_ms: d.w.t,
          authority: d.a.state(d.w.t),
          private_values: [],
        });
      } catch (x) {
        return x;
      }
      return null;
    })();
    expect(e).toBeInstanceOf(DrillRefused);
    for (const r of (e as DrillRefused).refusals) seen.add(r.code);
    expect((e as DrillRefused).refusals[0]?.code).toBe("cleanup_waiting");
  });

  it("statement_leaks: a private value the statement would carry", async () => {
    const d = await drill({ defend: "on" });
    d.w.undoAll();
    const c = await d.clean();
    expect(() =>
      buildStatement(d.m, c, {
        domain: "example.com",
        release: { version: "0.4.0-alpha.4", release_txt_sha256: "a".repeat(64) },
        hosting: "eks",
        order: d.view,
        defend_orders: [],
        coverage: { accounts_watched: 1, accounts_in_org: 1, regions: 1, trail_ok: true },
        open_findings: { critical: 0, high: 0, medium: 0, low: 0 },
        issued_ms: d.w.t,
        authority: d.a.state(d.w.t),
        private_values: ["example"],
      }),
    ).toThrow(/statement_leaks/);
    seen.add("statement_leaks");
  });

  it("scratch_publish: a statement measured under test timing never publishes", async () => {
    const d = await sealed({ defend: "on" });
    expect(() => assertPublishable(d.st)).not.toThrow();
    expect(() => assertPublishable({ ...d.st, schema: "wd.proof/2-scratch" })).toThrow(/scratch_publish/);
    seen.add("scratch_publish");
  });

  it("builds the statement's schema from the export's records, so a rig's short lock gets the scratch schema", async () => {
    const d = await sealed({ defend: "on" });
    expect(d.st.schema).toBe("wd.proof/2");
    const authority = d.a.state(d.w.t);
    const rig: FoldState = {
      ...authority,
      decisions: authority.decisions.map((x) =>
        x.body_sha256 === d.view.body_sha256 && x.active_ms !== null
          ? { ...x, effective_at: x.active_ms + 120_000 }
          : x,
      ),
    };
    const st = buildStatement(d.m, d.c, {
      domain: "example.com",
      release: { version: "0.4.0-alpha.4", release_txt_sha256: "a".repeat(64) },
      hosting: "eks",
      order: d.view,
      defend_orders: d.pre.ok ? d.pre.orders : [],
      coverage: { accounts_watched: 1, accounts_in_org: 1, regions: 1, trail_ok: true },
      open_findings: { critical: 0, high: 0, medium: 0, low: 0 },
      issued_ms: d.w.t,
      authority: rig,
      private_values: [],
    });
    expect(st.schema).toBe("wd.proof/2-scratch");
    expect(() => assertPublishable(st)).toThrow(/scratch_publish/);
  });
});

describe("the refusal list", () => {
  it("gives each code one sentence that ends with what to do", () => {
    for (const [code, s] of Object.entries(DRILL_REFUSALS)) {
      expect(s, code).toMatch(/^[A-Z].*\.$/);
      expect(s.split(/\.\s/).length, code).toBeLessThanOrEqual(2);
      expect(s, code).not.toMatch(/\b(secure|guarantee|certified)\b/i);
    }
  });

  it("has every code reached by a test above (tests in a file run in order)", () => {
    expect([...Object.keys(DRILL_REFUSALS)].filter((c) => !seen.has(c as DrillRefusalCode))).toEqual([]);
  });
});

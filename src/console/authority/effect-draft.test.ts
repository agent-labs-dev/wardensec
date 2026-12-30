import { describe, expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { fold } from "../../authority/kernel/fold.js";
import { projectedMonthlyCost } from "../../authority/kernel/policykeys/cost.js";
import { evaluateChange, POLICY_DEFAULTS, valueSha256 } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { RULEPACK_CTX, rulePackBytes, rulePackSha256 } from "../../release/rulepack.js";
import { DASH_ACCT_A, dashRunId, emptyDashboardInput } from "../../render/__fixtures__/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { rule as wdcRule } from "../../rules/custom/__fixtures__/estate.js";
import { FIELDS_SHA256 } from "../../rules/custom/fields.js";
import { ACCOUNT, DAY, keeperId, Ledger, newKey } from "../../testing/authority-ledger.js";
import { defendTestLicense } from "../../testing/license-keys.js";
import {
  basisScanOf,
  computePolicyEffect,
  costLine,
  draftPolicyChange,
  newestFinishedScan,
  type PolicyChangeInput,
  policyWarrantFromBody,
  scanBasisWords,
  warrantWords,
} from "./effect-draft.js";

// The console computes the effect the kernel will recompute, the cost and load rule, and the warrant in plain words,
// recomputed from the drafted body.

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

const K1 = keeperId(1);
const BASIS = { run_id: "run-2026-10-19", report_hash: "e".repeat(64), quiets: ["fa", "fb"], quiets_total: 2 };

function folded(licensed = false) {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a], undefined, licensed ? { license: defendTestLicense(ACCOUNT, L.t - DAY) } : {});
  return { L, a, state: fold(L.input(), L.now()), now: new Date(L.t) };
}

const input = (change: PolicyChangeInput["change"], o: Partial<PolicyChangeInput> = {}): PolicyChangeInput => ({
  change,
  expires: null,
  ceiling: null,
  basis: null,
  ...o,
});

describe("the effect, computed in the console", () => {
  it("signs the class and the hashes the kernel recomputes, and the fold finds no effect to refuse", () => {
    const { L, a, state, now } = folded();
    const out = computePolicyEffect(state, input({ key: "rules.packs", op: "add", value: "cognito" }), now);
    if (!out.ok) throw new Error(out.refusal);
    expect(out.effect.class).toBe("loud");
    expect(out.effect.before_sha256).toBe(valueSha256(["core"]));
    expect(out.effect.after_sha256).toBe(valueSha256(["core", "cognito"]));
    expect(out.effect.expires).toBeNull();
    const placed = L.put(
      "policy.change",
      K1,
      { ...(out.effect.fields as Record<string, Json>), reason: "More." },
      { key: a, refused: true },
    );
    const s = fold(L.input(), L.now());
    // Past every effect check: the only refusal left is the licence this bare test install never had.
    expect(s.refused.find((r) => r.body_sha256 === placed.body_sha256)?.reason).toBe("unlicensed");
  });

  it("takes the value now from the fold, not the default", () => {
    const { state, now } = folded();
    const moved = { ...state, policy: { ...state.policy, "rules.shadow_days": 3 } };
    const out = computePolicyEffect(moved, input({ key: "rules.shadow_days", op: "set", value: 1 }), now, {});
    expect(out.ok && out.effect.before_sha256).toBe(valueSha256(3));
  });

  it("gives a quieting change a basis and a default end the kernel admits", () => {
    const { L, a, state, now } = folded(true);
    const out = computePolicyEffect(
      state,
      input({ key: "digest.min_severity", op: "set", value: "critical" }, { basis: BASIS }),
      now,
    );
    if (!out.ok) throw new Error(out.refusal);
    expect(out.effect.class).toBe("quiet");
    expect(out.effect.fields.effect).toEqual({
      class: "quiet",
      before_sha256: valueSha256("high"),
      after_sha256: valueSha256("critical"),
      basis: { run_id: BASIS.run_id, report_hash: BASIS.report_hash },
    });
    expect(Date.parse(out.effect.expires ?? "") - now.getTime()).toBeLessThanOrEqual(90 * DAY);
    const ok = L.put(
      "policy.change",
      K1,
      { ...(out.effect.fields as Record<string, Json>), reason: "Noisy." },
      {
        key: a,
      },
    );
    const s = fold(L.input(), L.now());
    expect(s.refused.find((r) => r.body_sha256 === ok.body_sha256)).toBeUndefined();
  });

  it("refuses a quieting change with no run to judge it against, and an end on a louder change", () => {
    const { state, now } = folded();
    const quiet = input({ key: "digest.min_severity", op: "set", value: "critical" });
    expect(computePolicyEffect(state, quiet, now)).toEqual({ ok: false, refusal: "basis_unavailable" });
    const loud = input({ key: "rules.packs", op: "add", value: "cognito" }, { expires: "2099-01-01T00:00:00Z" });
    expect(computePolicyEffect(state, loud, now)).toEqual({ ok: false, refusal: "expires_refused" });
    const tooFar = input(quiet.change, { basis: BASIS, expires: new Date(now.getTime() + 200 * DAY).toISOString() });
    expect(computePolicyEffect(state, { ...tooFar, expires: `${tooFar.expires?.slice(0, 19)}Z` }, now)).toEqual({
      ok: false,
      refusal: "expires_too_long",
    });
  });

  it("puts the quiets and a ceiling within [total, 2 total + 2] on an allowlist row", () => {
    const { state, now } = folded();
    const add = { key: "allowlists.intentionally_public_buckets", op: "add" as const, value: "assets-public" };
    const least = computePolicyEffect(state, input(add, { basis: BASIS }), now);
    if (!least.ok) throw new Error(least.refusal);
    expect(least.effect.fields.effect).toMatchObject({ quiets: ["fa", "fb"], quiets_total: 2, ceiling: 2 });
    const most = computePolicyEffect(state, input(add, { basis: BASIS, ceiling: 6 }), now);
    expect(most.ok && (most.effect.fields.effect as { ceiling: number }).ceiling).toBe(6);
    expect(computePolicyEffect(state, input(add, { basis: BASIS, ceiling: 7 }), now)).toEqual({
      ok: false,
      refusal: "bad_ceiling",
    });
    expect(computePolicyEffect(state, input(add, { basis: BASIS, ceiling: 1 }), now)).toEqual({
      ok: false,
      refusal: "bad_ceiling",
    });
  });

  it("show signed scope effects and retain the access hold", () => {
    const { state, now } = folded();
    const hub = state.install?.hub_account_id;
    if (hub === undefined) throw new Error("missing fixture install");
    const change = { key: "scope.accounts", op: "set" as const };
    const only = { mode: "only", accounts: [hub] };
    const quiet = computePolicyEffect(state, input({ ...change, value: only }, { basis: BASIS }), now);
    expect(quiet.ok && quiet.effect.expires).toBeTruthy();
    expect(quiet.ok && quiet.effect.class).toBe("quiet");
    const defended = { ...state, genesis_defend: { classes: [], effective: true } };
    expect(computePolicyEffect(defended, input({ ...change, value: only }, { basis: BASIS }), now)).toEqual({
      ok: false,
      refusal: "scope_holds_live",
    });
    const narrowed = { ...state, policy: { ...state.policy, [change.key]: only } };
    const wider = computePolicyEffect(narrowed, input({ ...change, value: { mode: "all", accounts: [] } }), now);
    if (!wider.ok) throw new Error(wider.refusal);
    expect(wider.effect).toMatchObject({ class: "access", lock_row: "access", expires: null });
    expect(warrantWords(wider.effect, { quorum: 1, lock_s: 86_400 }, now)).toContain(
      "Waits 24 hours so an approver can stop access to unintended resources.",
    );
  });

  it("passes the row's own refusal through as one word", () => {
    const { state, now } = folded();
    expect(computePolicyEffect(state, input({ key: "rules.shadow_days", op: "set", value: 7 }), now)).toEqual({
      ok: false,
      refusal: "no_change",
    });
    expect(computePolicyEffect(state, input({ key: "no.such", op: "set", value: 1 }), now)).toEqual({
      ok: false,
      refusal: "unknown_key",
    });
    expect(
      computePolicyEffect(state, input({ key: "observe.slo", op: "set", subject: "freshness", value: 900 }), now),
    ).toEqual({
      ok: false,
      refusal: "no_reader",
    });
    for (const value of ["root", "defend_authority"]) {
      expect(
        computePolicyEffect(state, input({ key: "assurance.second_path_classes", op: "add", value }), now),
      ).toEqual({ ok: false, refusal: "no_reader" });
    }
    expect(computePolicyEffect(state, input({ key: "assets.embers", op: "set", value: null }), now)).toEqual({
      ok: false,
      refusal: "no_change",
    });
    expect(computePolicyEffect(state, input({ key: "rules.shadow_days", op: "set", value: 900 }), now)).toEqual({
      ok: false,
      refusal: "bad_value",
    });
  });
});

// The cost and load rule is the kernel's, built into each priced row's classifier. The console keeps
// no price table and no rule of its own: it drafts the class `evaluateChange` returns and prices the warrant's cost
// line with the kernel's `projectedMonthlyCost`. (This replaces the console-side costAndLoad tests.)
describe("the cost and load rule is the kernel's (4.5)", () => {
  it("drafts a shorter interval at the kernel's class after the agents' budgets were lowered to nothing", () => {
    const { state, now } = folded();
    const lowered = {
      ...state,
      policy: { ...state.policy, "agents.budget.day_usd": 0, "agents.budget.chat_day_usd": 0 },
    };
    const out = computePolicyEffect(lowered, input({ key: "scan.interval_seconds", op: "set", value: 28_800 }), now);
    if (!out.ok) throw new Error(out.refusal);
    expect(out.effect.class).toBe("loud");
    // One price table: the warrant's figures are the kernel's projection, other keys at the release's defaults.
    expect(out.effect.cost).toEqual({
      before_usd: projectedMonthlyCost({ key: "scan.interval_seconds", value: 86_400 }) / 1e6,
      after_usd: projectedMonthlyCost({ key: "scan.interval_seconds", value: 28_800 }) / 1e6,
    });
  });

  it("drafts every priced raise at exactly the class the kernel gives it, never refusing one", () => {
    const { state, now } = folded();
    const raises: [string, Json][] = [
      ["budget.region_concurrency", 9],
      ["budget.insights_gb_per_run", 200],
      ["scan.interval_seconds", 3600],
      ["agents.budget.day_usd", 50_000],
      ["agents.max_gb_scanned_day", 50],
    ];
    const classes = new Set<string>();
    for (const [key, value] of raises) {
      const kernel = evaluateChange({ key, op: "set", value }, POLICY_DEFAULTS[key] as Json, {
        at_ms: now.getTime() as never,
      });
      if (!kernel.ok) throw new Error(`${key}: ${kernel.reason}`);
      const out = computePolicyEffect(state, input({ key, op: "set", value }), now);
      if (!out.ok) throw new Error(`${key}: ${out.refusal}`);
      expect(out.effect.class, key).toBe(kernel.class);
      classes.add(out.effect.class);
    }
    // The rule did raise some of them above loud, so this is not a table of loud changes.
    expect([...classes].some((c) => c === "access" || c === "root")).toBe(true);
  });

  it("prices only the keys the kernel prices", () => {
    expect(costLine("rules.packs", ["core"], ["core", "cognito"])).toBeNull();
    const c = costLine("agents.budget.day_usd", 1500, 3000);
    expect(c?.after_usd).toBeGreaterThan(c?.before_usd ?? Number.POSITIVE_INFINITY);
  });
});

describe("the warrant in plain words, recomputed from the body (5.1)", () => {
  it("says what a quieting change does, how long it waits, who hears and when it ends", () => {
    const { state, now } = folded();
    const end = new Date(Math.floor(now.getTime() / DAY) * DAY + 20 * DAY);
    const out = draftPolicyChange(
      state,
      {
        ...input({ key: "digest.min_severity", op: "set", value: "critical" }, { basis: BASIS }),
        expires: `${end.toISOString().slice(0, 10)}T00:00:00Z`,
        note: "Noisy.",
        actor: K1,
      },
      now,
    );
    if (!out.ok) throw new Error(out.refusal);
    const day = end.toLocaleDateString("en-GB", { day: "numeric", month: "long", timeZone: "UTC" });
    const year = end.getUTCFullYear() === now.getUTCFullYear() ? "" : ` ${end.getUTCFullYear()}`;
    expect(out.policy.words).toBe(
      `Makes Warden quieter. Waits 1 hour, then takes effect. Ends on ${day}${year} unless renewed.`,
    );
  });

  it("says a louder change takes effect once signed, and drafts the class the kernel computes", () => {
    const { state, now } = folded();
    const out = draftPolicyChange(
      state,
      { ...input({ key: "rules.packs", op: "add", value: "cognito" }), note: "More rules.", actor: K1 },
      now,
    );
    if (!out.ok) throw new Error(out.refusal);
    expect(out.policy.draft.cls).toBe("loud");
    expect(out.policy.words).toBe("Makes Warden louder. Takes effect once signed.");
    const body = JSON.parse(out.policy.draft.text) as Record<string, Json>;
    expect(body.reason).toBe("More rules.");
    expect(body.note).toBe("More rules.");
  });

  it("gives no words for a body whose value was changed after it was drafted", () => {
    const { state, now } = folded();
    const out = draftPolicyChange(
      state,
      { ...input({ key: "rules.packs", op: "add", value: "cognito" }), note: "More rules.", actor: K1 },
      now,
    );
    if (!out.ok) throw new Error(out.refusal);
    expect(policyWarrantFromBody(state, out.policy.draft.text, now)).toEqual({ ok: true, words: out.policy.words });
    const body = JSON.parse(out.policy.draft.text) as Record<string, Json>;
    const planted = canon({ ...body, change: { key: "rules.packs", op: "add", value: "edge" } });
    expect(policyWarrantFromBody(state, planted, now)).toEqual({ ok: false, refusal: "bad_body" });
  });
});

// A full scan that stopped at a limit is still a scan: a change is judged by the newest one that finished, and the
// review names that scan and what it did not read.
describe("the scan a change is judged by", () => {
  const NOON = new Date("2026-12-24T11:24:30Z");
  const board = (i: number, state: string, started: string, reads = { made: 0, tried: 0 }): DashboardInput => {
    const empty = emptyDashboardInput();
    return {
      ...empty,
      run: { ...empty.run, run_id: dashRunId(i), state: state as never, started },
      coverage: {
        ...empty.coverage,
        receipts: Array.from({ length: reads.tried }, (_, n) => ({
          collector: "s3",
          account: DASH_ACCT_A,
          region: "us-east-1",
          ...(n < reads.made ? { status: "OK" } : { status: "FAILED", reason: "Throttled" }),
        })),
      },
    };
  };
  const words = (state: string, reads?: { made: number; tried: number }) =>
    scanBasisWords(basisScanOf(board(1, state, "2026-12-24T11:14:00Z", reads)), NOON);

  it("names the scan, and what a scan with a limit did not read", () => {
    expect(words("COMPLETE", { made: 4, tried: 4 })).toBe("Based on the scan of 24 December, 11:14 UTC.");
    expect(words("PARTIAL", { made: 415, tried: 416 })).toBe(
      "Based on the scan of 24 December, 11:14 UTC. It finished 415 of 416 reads. Findings from the missing read are not counted here.",
    );
    expect(words("DEGRADED", { made: 10, tried: 13 })).toBe(
      "Based on the scan of 24 December, 11:14 UTC. It finished 10 of 13 reads. Findings from the 3 missing reads are not counted here.",
    );
    // Every read made and still a limit: a budget or a later step stopped early, and that is said too.
    expect(words("DEGRADED", { made: 4, tried: 4 })).toBe(
      "Based on the scan of 24 December, 11:14 UTC. It finished with limits, so it may have missed findings.",
    );
  });

  it("takes the newest scan that finished, passes over a failed one, and has none before the first", async () => {
    const boards = new Map<string, DashboardInput>();
    const store = (newest: DashboardInput | null, runs: DashboardInput[] = []) => {
      for (const b of runs) boards.set(b.run.run_id, b);
      const history = runs.map((b) => ({
        ...(emptyDashboardInput().history.runs[0] as DashboardInput["history"]["runs"][number]),
        run_id: b.run.run_id,
        started: b.run.started,
        state: b.run.state,
      }));
      return {
        dashboard: async () =>
          newest === null ? null : { ...newest, history: { schema_version: 1 as const, runs: history } },
        state: { getDashboardRunInput: async (id: string) => boards.get(id) ?? null },
      } as unknown as Parameters<typeof newestFinishedScan>[0];
    };
    const at = (h: number) => `2026-12-24T0${h}:00:00Z`;
    for (const state of ["COMPLETE", "PARTIAL", "DEGRADED"]) {
      expect((await newestFinishedScan(store(board(5, state, at(5)))))?.run.run_id, state).toBe(dashRunId(5));
    }
    const older = [board(1, "COMPLETE", at(1)), board(3, "PARTIAL", at(3)), board(4, "FAILED", at(4))];
    for (const state of ["FAILED", "FAILED_POST"]) {
      const newest = board(5, state, at(5));
      expect((await newestFinishedScan(store(newest, [...older, newest])))?.run.run_id, state).toBe(dashRunId(3));
      expect(await newestFinishedScan(store(newest, [newest])), state).toBeNull();
    }
    expect(await newestFinishedScan(store(null))).toBeNull();
  });

  it("puts the sentence last in the review, and only for the run the body signs", () => {
    const { state, now } = folded();
    const scan = basisScanOf(board(1, "PARTIAL", "2026-12-24T11:14:00Z", { made: 1, tried: 2 }));
    const change = input({ key: "digest.min_severity", op: "set", value: "critical" });
    const draft = (s: typeof scan) =>
      draftPolicyChange(state, { ...change, basis: { ...BASIS, scan: s }, note: "Noisy.", actor: K1 }, now);
    const own = draft({ ...scan, run_id: BASIS.run_id });
    if (!own.ok) throw new Error(own.refusal);
    expect(own.policy.words).toMatch(
      /unless renewed\. Based on the scan of 24 December(?: 2026)?, 11:14 UTC\. It finished 1 of 2 reads\. Findings from the missing read are not counted here\.$/,
    );
    // The body signs the run and its hash alone: the sentence is never part of it.
    expect(own.policy.draft.text).toContain(
      `"basis":{"report_hash":"${BASIS.report_hash}","run_id":"${BASIS.run_id}"}`,
    );
    expect(own.policy.draft.text).not.toContain("11:14");
    const other = draft(scan);
    expect(other.ok && other.policy.words).not.toContain("Based on the scan");
  });
});

// Adopting a rule pack is a `rules.vendor_pack` change classed from the two pack bodies.
describe("adopting a rule pack: the bodies the console supplies", () => {
  const rule = (id: string, severity: string) =>
    ({
      ...wdcRule(
        { over: "asset", kind: "s3.bucket", where: { ne: ["Versioning.Status", "Enabled"] } },
        { id: id as never, title: `Rule ${id}` },
      ),
      severity,
    }) as never;
  const pack = (serial: number, rules: unknown[]) =>
    rulePackBytes({
      v: 1,
      ctx: RULEPACK_CTX,
      serial,
      issued: "2026-10-20T06:00:00Z",
      min_release: "1.0.0",
      fields_sha256: FIELDS_SHA256,
      rules: rules as never,
      changes: [],
    });
  const P1 = pack(1, [rule("P-001", "medium")]);
  const P2 = pack(2, [rule("P-001", "medium"), rule("P-002", "high")]);
  const bodies = new Map([P1, P2].map((b) => [rulePackSha256(b), b]));
  const ref = (b: Uint8Array, serial: number) => ({ serial, sha256: rulePackSha256(b) });

  it("is refused as an unknown pack when the console has no bodies, and classed from them when it has", () => {
    const { state, now } = folded();
    const change = { key: "rules.vendor_pack", op: "set", value: ref(P1, 1) } as const;
    const without = computePolicyEffect(state, input(change), now);
    expect(without).toEqual({ ok: false, refusal: "pack_unknown" });
    const withBodies = computePolicyEffect(state, input(change), now, { bodies: (h) => bodies.get(h) ?? null });
    expect(withBodies.ok && withBodies.effect.class).toBe("loud");
  });

  it("is loud for additions alone and quiet for a move to an older serial, from the same two bodies", () => {
    const { state, now } = folded();
    const supply = { bodies: (h: string) => bodies.get(h) ?? null };
    const at = (serial: number, b: Uint8Array) => ({
      ...state,
      policy: { ...state.policy, "rules.vendor_pack": ref(b, serial) },
    });
    const up = computePolicyEffect(
      at(1, P1),
      input({ key: "rules.vendor_pack", op: "set", value: ref(P2, 2) }),
      now,
      supply,
    );
    expect(up.ok && up.effect.class).toBe("loud");
    const down = computePolicyEffect(
      at(2, P2),
      input({ key: "rules.vendor_pack", op: "set", value: ref(P1, 1) }, { basis: BASIS }),
      now,
      supply,
    );
    expect(down.ok && down.effect.class).toBe("quiet");
  });
});

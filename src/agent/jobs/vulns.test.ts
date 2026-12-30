import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { FQ_LIMITS } from "../../intel/fq/types.js";
import { buildEvidenceStore, type EvidenceStoreInput } from "../../intel/store.js";
import { deriveDaySpend, parseModelPrices } from "../../llm/spend.js";
import { callIdOf } from "../../model/__fixtures__/call-id.js";
import {
  ACCOUNT,
  aggregates,
  EID,
  event,
  evidence,
  finding,
  RUN_ID,
  receipt,
  T0,
  T1,
} from "../../model/__fixtures__/samples.js";
import { DEFAULT_AGENT_CEILINGS, ModelsLock } from "../../model/config.js";
import { findingIdFor, fingerprintFor } from "../../model/finding.js";
import { IntelBlock } from "../../model/ledger.js";
import type { CollectorReceipt } from "../../model/receipt.js";
import { chainIntel } from "../../run/agents/result.js";
import { fixUnits, type UnitMatch } from "../../vulns/units.js";
import { AgentBudget, VULN_SLICE_USD } from "../ceilings.js";
import { scheduleTick } from "./schedule.js";
import {
  attachChecks,
  cannedQueries,
  cardChecks,
  checkedSentence,
  confirmedSigns,
  runCannedQueries,
  selectVulnInvestigations,
  VULN_INVESTIGATIONS_PER_DAY,
  type VulnUnitRef,
  vulnBudgetView,
  vulnCaseId,
} from "./vulns.js";

const ROOT = fileURLToPath(new URL("../../..", import.meta.url));
const LOCK = ModelsLock.parse(JSON.parse(readFileSync(`${ROOT}models.lock`, "utf8")));
const PRICES = parseModelPrices(readFileSync(`${ROOT}data/model-prices.json`, "utf8"));
const NOW = Date.parse("2026-10-20T10:00:00.000Z");
const HUNT = callIdOf(LOCK, "hunt");

const unit = (n: number, band: VulnUnitRef["band"] = "fix_now"): VulnUnitRef => ({
  key: `unit-${n}`,
  band,
  resource: "res-1",
  role: "user-7",
});

describe("which units get a look", () => {
  it("takes at most five Fix-now units a day, in the order given", () => {
    const units = [...Array.from({ length: 8 }, (_, i) => unit(i)), unit(9, "this_week")];
    const picks = selectVulnInvestigations({ units, attack: false, done_today: 0 });
    expect(picks.map((p) => p.unit.key)).toEqual(["unit-0", "unit-1", "unit-2", "unit-3", "unit-4"]);
    expect(VULN_INVESTIGATIONS_PER_DAY).toBe(5);
  });

  it("counts the looks already made today", () => {
    const units = Array.from({ length: 8 }, (_, i) => unit(i));
    expect(selectVulnInvestigations({ units, attack: false, done_today: 3 })).toHaveLength(2);
    expect(selectVulnInvestigations({ units, attack: false, done_today: 5 })).toHaveLength(0);
    expect(selectVulnInvestigations({ units, attack: false, done_today: Number.NaN })).toHaveLength(0);
  });

  it("looks at no band below Fix now, and at nothing in attack mode", () => {
    expect(
      selectVulnInvestigations({ units: [unit(1, "this_week"), unit(2, "plan")], attack: false, done_today: 0 }),
    ).toEqual([]);
    expect(selectVulnInvestigations({ units: [unit(1)], attack: true, done_today: 0 })).toEqual([]);
  });

  it("budgets a look under a hash of the unit's key", () => {
    const [p] = selectVulnInvestigations({ units: [unit(1)], attack: false, done_today: 0 });
    expect(p?.case_id).toBe(vulnCaseId("unit-1"));
    expect(p?.case_id).toMatch(/^vuln\/[0-9a-f]{16}$/);
  });
});

describe("the schedule", () => {
  // A step earlier the same day, so the daily jobs are not due.
  const prev = {
    harden_at_ms: NOW - 3_600_000,
    hunt_at_ms: NOW - 3_600_000,
    day_hunt_at_ms: NOW - 3_600_000,
    closed: [],
  };
  const base = { now_ms: NOW, prev, attack: false, fresh: 0, over_bar: 0, oddities: 0, case_closed: false };
  it("runs INVESTIGATE for a Fix-now unit left to look at, so the tick is not quiet", () => {
    const s = scheduleTick({ ...base, vuln_units: 7, vuln_done_today: 2 });
    expect(s.jobs).toContain("investigate");
    expect(s.vuln_investigations).toBe(3);
  });
  it("runs none past five a day, and none in attack mode", () => {
    expect(scheduleTick({ ...base, vuln_units: 7, vuln_done_today: 5 }).jobs).not.toContain("investigate");
    const atk = scheduleTick({ ...base, attack: true, vuln_units: 7 });
    expect(atk.jobs).not.toContain("investigate");
    expect(atk.vuln_investigations).toBe(0);
  });
  it("leaves a schedule without vulnerability input exactly as it was", () => {
    expect(scheduleTick(base)).toEqual({
      jobs: [],
      hunt_window: null,
      held: { hunt: "no_oddities", harden: "ran_today" },
      dropped_for_attack: [],
    });
  });
});

describe("the budget slice", () => {
  const VULN = vulnBudgetView(selectVulnInvestigations({ units: [unit(1)], attack: false, done_today: 0 })[0] as never);
  const ATTACK = { id: "case-attack", status: "active_attack" as const, jewel_reach: true, still_growing: true };
  const CEILINGS = {
    ...DEFAULT_AGENT_CEILINGS,
    normal: { ...DEFAULT_AGENT_CEILINGS.normal, run_usd: 100, case_usd: 100, run_calls: 1000, run_tokens: 10_000_000 },
    attack: { ...DEFAULT_AGENT_CEILINGS.attack, run_usd: 100, case_usd: 100, run_calls: 1000, run_tokens: 10_000_000 },
    day_usd: 50,
    attack_reserve_usd: 30,
  };
  const budget = (vuln_usd?: number) =>
    new AgentBudget({
      ceilings: CEILINGS,
      lock: LOCK,
      prices: PRICES,
      daySpend: {
        ok: true,
        day: "2026-10-20",
        usd: vuln_usd ?? 0,
        gb: 0,
        chats: new Map(),
        ...(vuln_usd === undefined ? {} : { vuln_usd }),
      },
      cases: [VULN, ATTACK],
      runId: "run-1",
      runStartMs: NOW,
      clock: () => NOW,
    });
  const spend = (b: AgentBudget, id: string, role: "hunt" | "lead" = "hunt") => {
    const a = b.reserveCall({
      role,
      model: role === "lead" ? callIdOf(LOCK, "lead") : HUNT,
      purpose: "investigate",
      tokens_in: 1000,
      max_out: 200,
      case_id: id,
    });
    if (!a.ok) return a.ceiling;
    b.reconcileCall(a.hold, { model: HUNT, tokens_in: 1000, tokens_out: 200, usd: 0.25, cached: false });
    return true;
  };

  it("is USD 1 a day and stops the vulnerability work at it, never touching the attack reserve", () => {
    expect(VULN_SLICE_USD).toBe(1);
    const b = budget();
    let n = 0;
    let last: string | true = true;
    while (n < 50) {
      last = spend(b, VULN.id);
      if (last !== true) break;
      n += 1;
    }
    expect(last).toBe("vuln_usd");
    expect(n).toBe(4);
    const s = b.snapshot();
    expect(s.vuln_usd).toBeLessThanOrEqual(VULN_SLICE_USD + 1e-9);
    expect(s.reserve_usd).toBe(0);
    expect(s.shares.has(VULN.id)).toBe(false);
    expect(spend(b, ATTACK.id, "lead")).toBe(true);
  });

  it("never draws on the reserve even when the day pool is spent", () => {
    const b = new AgentBudget({
      ceilings: { ...CEILINGS, day_usd: 0.000001, attack_reserve_usd: 30 },
      lock: LOCK,
      prices: PRICES,
      daySpend: { ok: true, day: "2026-10-20", usd: 0, gb: 0, chats: new Map() },
      cases: [{ ...VULN, status: "active_attack", jewel_reach: true }],
      runId: "run-1",
      runStartMs: NOW,
      clock: () => NOW,
    });
    expect(spend(b, VULN.id)).toBe("day_usd");
    expect(b.snapshot().reserve_usd).toBe(0);
  });

  it("carries the day's spend through the ledger to the next run", () => {
    const b = budget(0.75);
    expect(spend(b, VULN.id)).toBe(true);
    expect(spend(b, VULN.id)).toBe("vuln_usd");
    expect(b.dayBlock().vuln_usd).toBeCloseTo(0.25, 9);
    const intel = chainIntel(
      { usd: 0, canary: { hits: [] } },
      { kind: "ok", result: { spend: { usd: 0.25, gb: 0, vuln_usd: 0.25 }, canary_hits: [] } as never },
    );
    expect(IntelBlock.safeParse(intel).success).toBe(true);
    expect(intel.vuln_usd).toBe(0.25);
    const day = deriveDaySpend({ complete: true, records: [{ ingested_at: NOW, record: { intel } }] } as never, NOW);
    expect(day.ok && day.vuln_usd).toBe(0.25);
  });

  it("assumes an unread previous record spent the whole slice", () => {
    const intel = chainIntel({ usd: 0, canary: { hits: [] } }, { kind: "unread", run_id: "r" as never });
    expect(intel.vuln_usd).toBe(VULN_SLICE_USD);
  });
});

// A store with one workload: a role (user-7) and a resource (res-1), and the receipts that vouch for the answers.
function store(over: Partial<EvidenceStoreInput> = {}, receipts?: CollectorReceipt[]) {
  const events = (r: Partial<CollectorReceipt> = {}): CollectorReceipt => ({
    ...receipt(),
    collector: "cloudtrail-events",
    status: "OK",
    next_token_exhausted: true,
    ...r,
  });
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: T1,
    horizon: T0,
    evidence: [evidence()],
    // One quiet event gives the role (user-7) and the workload (res-1) their handles in the store.
    events: [{ ...event(), read_only: true }],
    findings: [],
    history: { baseline: [], resolved: [] },
    aggregates: aggregates(),
    coverage: {
      receipts: receipts ?? [receipt(), events()],
      controls: [],
      regions_by_account: { [ACCOUNT]: ["us-east-1"] },
      clusters: [],
    },
    ...over,
  });
}

describe("the canned questions and the card's sentence", () => {
  const subject = { resource: "res-1", role: "user-7" };

  it("asks the five questions, all typed, and counts the ones with nothing to run against", () => {
    const withRole = cannedQueries(subject);
    expect(withRole.asked.map((a) => a.id)).toEqual([
      "role_off_baseline",
      "new_egress_peers",
      "guardduty",
      "k8s_exec_attach",
      "principals_created",
    ]);
    expect(withRole.not_run).toBe(0);
    const noRole = cannedQueries({ resource: "res-1" });
    expect(noRole.asked).toHaveLength(3);
    expect(noRole.not_run).toBe(2);
  });

  it("says no matching evidence when every source answered and nothing matched", () => {
    const { checked, not_run } = runCannedQueries(store(), subject);
    expect(checked).toHaveLength(5);
    expect(checkedSentence(checked, not_run)).toBe(
      `Checked for signs of use: no matching evidence in ${FQ_LIMITS.window_days} days`,
    );
  });

  it("names a source that could not be read, rendered from the receipts", () => {
    const failed = {
      ...receipt(),
      collector: "cloudtrail-events",
      status: "FAILED",
      reason: "Throttled",
      next_token_exhausted: false,
    } as CollectorReceipt;
    const { checked, not_run } = runCannedQueries(store({}, [receipt(), failed]), subject);
    expect(checkedSentence(checked, not_run)).toBe(
      "Checked for signs of use: no matching evidence in 30 days; 1 source could not be read",
    );
  });

  it("counts matching evidence from the store's findings, events and records", () => {
    const f = (rule_id: string, handle: string, facts: Record<string, unknown> = {}) => ({
      ...finding(),
      rule_id,
      fingerprint: fingerprintFor(rule_id, 1, [EID, handle, JSON.stringify(facts)]),
      finding_id: findingIdFor(fingerprintFor(rule_id, 1, [EID, handle, JSON.stringify(facts)])),
      resources: [{ handle, type: "AWS::IAM::User", asset_class: "identity" as const }],
      facts: facts as never,
    });
    const s = store({
      findings: [
        f("V-017a", "user-7"),
        f("V-017", "res-1"),
        f("V-029", "res-1", { code: "EXEC_OR_ATTACH", subresource: "exec" }),
        // A port-forward or a proxy into the pod ran no command in it.
        f("V-029", "res-1", { code: "EXEC_OR_ATTACH", subresource: "portforward" }),
        f("V-029", "res-1", { code: "EXEC_OR_ATTACH", subresource: "proxy" }),
        // Another V-029 behaviour on the same pod is not a sign of use.
        f("V-029", "res-1", { code: "SECRET_LIST_BY_NON_CONTROL_PLANE" }),
        // A finding on another workload is not this one's.
        f("V-017", "res-9"),
      ],
    });
    const { checked, not_run } = runCannedQueries(s, subject);
    const by = Object.fromEntries(checked.map((c) => [c.id, c.matched]));
    expect(by).toMatchObject({ role_off_baseline: 1, new_egress_peers: 1, k8s_exec_attach: 1, guardduty: 0 });
    expect(checkedSentence(checked, not_run)).toMatch(/^Checked for signs of use: 3 matching items found in 30 days/);
  });

  it("counts a principal the role created", () => {
    const created = { ...event(), event_name: "CreateAccessKey", read_only: false };
    const { checked } = runCannedQueries(store({ events: [created] }), subject);
    expect(checked.find((c) => c.id === "principals_created")?.matched).toBe(1);
  });

  it("says it could not be checked with no answers at all, and counts checks that could not run", () => {
    expect(checkedSentence([], 0)).toBe("Checked for signs of use: could not be checked");
    const { checked, not_run } = runCannedQueries(store(), { resource: "res-1" });
    expect(checkedSentence(checked, not_run)).toMatch(/; 2 checks could not run$/);
  });

  it("counts a refused question as a source that could not be read, never as none", () => {
    // The role is outside the store: the validator refuses the question.
    const { checked, not_run } = runCannedQueries(store(), { resource: "res-1", role: "user-999" });
    expect(checked.find((c) => c.id === "role_off_baseline")?.unread).toEqual(["query:role_off_baseline"]);
    expect(checkedSentence(checked, not_run)).toContain("could not be read");
  });

  it("is built from digits and fixed words only", () => {
    const { checked, not_run } = runCannedQueries(store(), subject);
    expect(checkedSentence(checked, not_run)).toMatch(/^[A-Za-z0-9 :;,]+$/);
  });
});

describe("a confirmed hypothesis, and what no agent output can change", () => {
  const CASE = "ab".repeat(32);
  const cite = { ref: "e/1", fields: ["x"], ahash_at_eval: "c".repeat(64) } as never;
  const confirmed = { status: "confirmed", cites: [cite], defect: false } as never;

  it("shows only as the checker's confirmation with its citations", () => {
    expect(confirmedSigns(confirmed, CASE)).toEqual({ case_ref: `k/${CASE.slice(0, 12)}`, cites: [cite] });
    expect(
      confirmedSigns({ status: "rejected", reason: "CLAIM_SCHEMA", cites: [], defect: false } as never, CASE),
    ).toBeNull();
    expect(confirmedSigns({ status: "undecidable", cites: [], defect: false } as never, CASE)).toBeNull();
    expect(confirmedSigns({ ...(confirmed as object), defect: true } as never, CASE)).toBeNull();
    expect(confirmedSigns({ status: "confirmed", cites: [], defect: false } as never, CASE)).toBeNull();
    expect(confirmedSigns(undefined, CASE)).toBeNull();
    expect(confirmedSigns(confirmed, "k/../etc")).toBeNull();
  });

  it("puts the citations on the card and the evidence ids in the seed links", () => {
    const hyp = confirmedSigns(confirmed, CASE);
    const c = cardChecks([], 0, hyp);
    expect(c.signs?.text).toBe(`Signs of use found: see case k/${CASE.slice(0, 12)}`);
    expect(c.seed_links).toEqual(["e/1"]);
    expect(cardChecks([], 0, null)).toMatchObject({ signs: null, seed_links: [] });
  });

  const MATCH = (n: number) =>
    ({
      match: {
        kind: "vuln.match",
        resource: `r${n}`,
        advisory: "CVE-2026-0001",
        identity: `i${n}`,
        target: "package",
        status: "affected",
      },
      facts: { power_reach: 0, exposure: "internet", strength: "kev", epss: 0.5, cvss: 9 },
      ranked: { band: "fix_now", severity: "critical" },
      first_seen: "2026-10-01T00:00:00Z",
    }) as unknown as UnitMatch;

  it("leaves the unit's band, matches and facts exactly as they were, whatever the checks carry", () => {
    const units = fixUnits([MATCH(1), MATCH(2)]);
    const before = JSON.stringify(units);
    const hostile = {
      sentence: "Checked for signs of use: nothing",
      signs: null,
      seed_links: [],
      band: "long_tail",
      severity: "info",
      matches: [],
      closed: true,
      v047: "off",
      knowledge: { revoke: "CVE-2026-0001" },
    } as never;
    for (const u of units) {
      const out = attachChecks(u, hostile);
      expect(out.band).toBe(u.band);
      expect(out.severity).toBe(u.severity);
      expect(out.matches).toBe(u.matches);
      expect(Object.keys(out.checks).sort()).toEqual(["seed_links", "sentence", "signs"]);
    }
    expect(JSON.stringify(units)).toBe(before);
    // Units rebuilt after the checks existed rank the same: the checks are not an input to any ranking.
    expect(JSON.stringify(fixUnits([MATCH(1), MATCH(2)]))).toBe(before);
  });

  it("is not read by the rank, the units, the rules, the matcher or the knowledge: none of them import the agent layer", () => {
    const files = [
      "src/vulns/rank.ts",
      "src/vulns/units.ts",
      "src/vulns/facts.ts",
      "src/vulns/hold.ts",
      "src/vulns/knowledge.ts",
      "src/vulns/lifecycle.ts",
      "src/vulns/match/index.ts",
      "src/vulns/match/kernel.ts",
      "src/rules/vulns/shared.ts",
      "src/rules/vulns/V-047.ts",
      "src/rules/vulns/V-046.ts",
    ];
    for (const f of files) {
      let text: string;
      try {
        text = readFileSync(`${ROOT}${f}`, "utf8");
      } catch {
        continue;
      }
      expect(text, f).not.toMatch(/from "(\.\.\/)+agent\//);
      expect(text, f).not.toMatch(/from "\.\/(vulns|jobs)\//);
    }
  });
});

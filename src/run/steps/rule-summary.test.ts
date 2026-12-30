import { describe, expect, it } from "vitest";
import { makeEstate } from "../../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../../config/load.js";
import { parseReceipt, ReceiptTally, serialiseReceipt } from "../../lane/receipt.js";
import { LANE_RULE_IDS } from "../../lane/rules/index.js";
import { createObsLogger } from "../../log.js";
import { finding as sampleFinding } from "../../model/__fixtures__/samples.js";
import { type Finding, RunObjectsList, SnapshotManifest, stateKeys } from "../../model/index.js";
import { sha256Hex } from "../../model/primitives.js";
import { LaneRuleSummary, RuleSummary } from "../../model/rule-summary.js";
import { rulesForPacks } from "../../rules/index.js";
import type { Rule } from "../../rules/types.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  installAwsMocks,
  makeOfflineEstate,
} from "../__fixtures__/estate.js";
import { compositionOf } from "../composition.js";
import { isOpen } from "../digest.js";
import { runLifecycle } from "../lifecycle.js";
import { laneRuleSummary, ruleSummary } from "../rule-summary.js";
import { buildStages } from "../stages.js";

// the per-run rule summary. Written once beside the manifest, derived from what the run already counted (the engine's
// coverage lines through each rule's needs, the findings after the diff, the lane receipt's hits_by_rule), never
// counted a second time. Fixed fields and counts only.

const INSTANCE = "wardensec";
const log = createObsLogger({ level: "silent" });

async function run(estate: Estate, n = 1) {
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const built = buildStages(estate.deps(n));
  return await runLifecycle({
    config: loadConfig({ paths, env: {}, needs: NEEDS_RUN }),
    log,
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("rule-summary"),
    ...built,
  });
}

function bytesOf(estate: Estate, key: string): Uint8Array {
  const bytes = estate.bucket.objects.get(key);
  expect(bytes, key).toBeDefined();
  return bytes as Uint8Array;
}

function json(estate: Estate, key: string): unknown {
  return JSON.parse(Buffer.from(bytesOf(estate, key)).toString("utf8"));
}

function checkOf(rule: Rule, f: Finding): string {
  if (rule.checks === undefined) return rule.id;
  const v = f.facts[rule.checkFact ?? "check"];
  return typeof v === "string" ? v : "";
}

// The summary against what the run itself counted: one entry per rule of the run's packs, one per declared check
// (or the rule itself), its outcome and unread places from the engine's needs lines, its findings from the board.
async function expectDerived(estate: Estate, n = 1) {
  const result = await run(estate, n);
  const key = stateKeys.ruleSummary(INSTANCE, result.run_id);
  const summary = RuleSummary.parse(json(estate, key));
  const c = compositionOf(result.artifacts);
  const engine = c.detection?.engine;
  expect(engine).toBeDefined();
  if (engine === undefined) throw new Error("no engine");
  const manifest = SnapshotManifest.parse(json(estate, stateKeys.manifest(INSTANCE, result.run_id)));
  const rules = rulesForPacks(manifest.packs);
  expect(summary.run_id).toBe(result.run_id);
  expect(summary.rules.map((r) => r.rule)).toEqual(rules.map((r) => r.id));
  for (const rule of rules) {
    const entry = summary.rules.find((r) => r.rule === rule.id);
    expect(entry?.version).toBe(rule.version);
    expect(entry?.source).toBe("warden");
    const ids = rule.checks === undefined ? [rule.id] : rule.checks.map((x) => x.id);
    expect(entry?.checks.map((x) => x.id)).toEqual(ids);
    for (const check of entry?.checks ?? []) {
      const at = `${rule.id} ${check.id}`;
      const line = engine.needs.find(
        (n) => n.rule_id === rule.id && (rule.checks === undefined ? n.check === undefined : n.check === check.id),
      );
      const skipped = engine.skipped.some(
        (s) => s.rule_id === rule.id && (s.check === undefined || s.check === check.id),
      );
      const evaluated = engine.evaluated.includes(rule.id);
      const errored = engine.errors.some((e) => e.rule_id === rule.id);
      const unread = (line?.scopes_unmet ?? 0) > 0 || line?.held !== undefined;
      const nowhere = engine.unobserved.some(
        (u) => u.rule_id === rule.id && u.check === check.id && u.status === "ABSENT" && u.scope === undefined,
      );
      const outcome = !evaluated || skipped ? "skipped" : errored || unread || nowhere ? "unobserved" : "ran";
      expect(check.outcome, at).toBe(outcome);
      expect(check.unobserved_scopes, at).toBe(line?.scopes_unmet ?? 0);
      const mine = result.artifacts.findings.filter((f) => f.rule_id === rule.id && checkOf(rule, f) === check.id);
      expect(check.findings_new, at).toBe(mine.filter((f) => f.state === "NEW" || f.state === "REOPENED").length);
      expect(check.findings_open, at).toBe(mine.filter(isOpen).length);
    }
  }
  // Written once and listed in the run's objects list, so the record's chain binds its bytes.
  const list = RunObjectsList.parse(json(estate, stateKeys.objects(INSTANCE, result.run_id)));
  const bytes = bytesOf(estate, key);
  expect(list.find((o) => o.key === key)).toMatchObject({ sha256: sha256Hex(bytes), bytes: bytes.byteLength });
  return { summary, manifest, result, text: Buffer.from(bytes).toString("utf8") };
}

describe("the per-run rule summary", () => {
  it("is written once beside the manifest and equals the run's coverage lines and findings", async () => {
    // The owner signed before anything the estate did: the run records that watch start and judges from it.
    const estate = makeOfflineEstate({ signed: true });
    estate.scenario.plants = true;
    const { summary, manifest, result } = await expectDerived(estate);
    expect(result.state).toBe("COMPLETE");
    // The planted estate gives the board findings, so the counts are not all zero. A first run enters every finding
    // as the baseline, save one whose latest call it watched (made at or after its watch start): that one is new.
    expect(summary.rules.some((r) => r.checks.some((x) => (x.findings_open ?? 0) > 0))).toBe(true);
    const since = manifest.watching_since;
    expect(since).toBeDefined();
    const watched = (f: Finding) =>
      since !== undefined &&
      typeof f.facts.last_call_at === "string" &&
      Date.parse(f.facts.last_call_at) >= Date.parse(since);
    for (const f of result.artifacts.findings.filter((x) => x.state === "NEW")) expect(watched(f), f.title).toBe(true);
    // Every rule that evaluated was timed.
    expect(summary.rules.every((r) => r.ms === null || Number.isSafeInteger(r.ms))).toBe(true);
    expect(summary.rules.some((r) => r.ms !== null)).toBe(true);
  }, 90_000);

  it("counts what the diff made new on the next day's run", async () => {
    const estate = makeOfflineEstate();
    const first = await run(estate);
    expect(first.state).toBe("COMPLETE");
    estate.scenario.plants = true;
    estate.clock.advance(24 * 3600 * 1000);
    const { summary } = await expectDerived(estate, 2);
    expect(summary.rules.some((r) => r.checks.some((x) => x.findings_new > 0))).toBe(true);
  }, 120_000);

  it("names checks that could not read as skipped or unobserved, never ran, when a collector is refused", async () => {
    const estate = makeOfflineEstate();
    estate.scenario.iamDenied = true;
    const { summary } = await expectDerived(estate);
    // Role trust is read from the refused account authorization details.
    const trust = summary.rules.find((r) => r.rule === "V-009")?.checks.find((x) => x.id === "external_account_trust");
    expect(trust?.outcome).toBeDefined();
    expect(trust?.outcome).not.toBe("ran");
  }, 90_000);

  it("carries no estate text: no account, region, cluster, record id or name", async () => {
    const estate = makeOfflineEstate();
    estate.scenario.plants = true;
    const { manifest, text, result } = await expectDerived(estate);
    const words = new Set<string>([
      ...manifest.coverage.accounts,
      ...Object.values(manifest.coverage.regions_by_account).flat(),
      ...manifest.coverage.clusters.map((x) => x.name),
      ...Object.keys(manifest.evidence_index),
      ...result.artifacts.findings.flatMap((f) => [f.finding_id, f.fingerprint, f.title]),
    ]);
    for (const w of words) if (w.length >= 4) expect(text.includes(w), w).toBe(false);
    expect(text).not.toMatch(/arn:/);
  }, 90_000);
});

describe("ruleSummary, the derivation", () => {
  const rule = (id: `V-${string}`, checks?: string[]): Rule =>
    ({
      id,
      version: "1.2",
      title: "T",
      pack: "core",
      mode: ["state"],
      band: ["low", "high"],
      sources: ["aws ID-01"],
      needs: ["iam.user"],
      ...(checks === undefined
        ? {}
        : { checkFact: "check", checks: checks.map((c) => ({ id: c, mode: "state", needs: ["iam.user"] })) }),
      evaluate: () => [],
      fingerprint: () => "a".repeat(64),
      remediation: "R-01",
    }) as unknown as Rule;
  const f = (rule_id: string, state: Finding["state"], check?: string): Finding =>
    ({ ...sampleFinding(), rule_id, state, facts: check === undefined ? {} : { check } }) as Finding;

  it("reads ran, unobserved and skipped from the engine's lines, and counts findings per check", () => {
    const out = ruleSummary({
      run_id: "01J0000000000000000000000A",
      rules: [rule("V-901", ["a", "b", "c"]), rule("V-902"), rule("V-903"), rule("V-904")],
      engine: {
        evaluated: ["V-901", "V-902", "V-904"],
        needs: [
          { rule_id: "V-901", check: "a", met: true, missing: [], scopes_unmet: 0 },
          { rule_id: "V-901", check: "b", met: true, missing: [], scopes_unmet: 3 },
          { rule_id: "V-901", check: "c", met: false, missing: ["iam.user"], scopes_unmet: 0 },
          { rule_id: "V-902", met: true, missing: [], scopes_unmet: 0 },
          { rule_id: "V-903", met: false, missing: ["iam.user"], scopes_unmet: 0 },
          { rule_id: "V-904", met: true, missing: [], scopes_unmet: 0 },
        ],
        skipped: [
          { rule_id: "V-901", check: "c", missing: ["iam.user"] },
          { rule_id: "V-903", missing: ["iam.user"] },
        ],
        unobserved: [],
        // A rule that evaluated but whose own unobserved hook threw cannot say it read everywhere.
        errors: [{ rule_id: "V-904", error: "TypeError" }],
      },
      findings: [
        f("V-901", "NEW", "a"),
        f("V-901", "REOPENED", "a"),
        f("V-901", "PERSISTING", "a"),
        f("V-901", "RESOLVED", "a"),
        f("V-901", "SHADOW", "b"),
        f("V-902", "BASELINE"),
        f("V-999", "NEW"),
      ],
      ms: new Map([
        ["V-901", 12.6],
        ["V-902", 0.2],
      ]),
    });
    expect(out).toEqual({
      schema_version: 1,
      run_id: "01J0000000000000000000000A",
      rules: [
        {
          rule: "V-901",
          version: "1.2",
          source: "warden",
          ms: 13,
          checks: [
            { id: "a", outcome: "ran", unobserved_scopes: 0, findings_new: 2, findings_open: 3 },
            { id: "b", outcome: "unobserved", unobserved_scopes: 3, findings_new: 0, findings_open: 0 },
            {
              id: "c",
              missing_inputs: ["iam.user"],
              outcome: "skipped",
              unobserved_scopes: 0,
              findings_new: 0,
              findings_open: 0,
            },
          ],
        },
        {
          rule: "V-902",
          version: "1.2",
          source: "warden",
          ms: 0,
          checks: [{ id: "V-902", outcome: "ran", unobserved_scopes: 0, findings_new: 0, findings_open: 1 }],
        },
        {
          rule: "V-903",
          version: "1.2",
          source: "warden",
          ms: null,
          checks: [
            {
              id: "V-903",
              missing_inputs: ["iam.user"],
              outcome: "skipped",
              unobserved_scopes: 0,
              findings_new: 0,
              findings_open: 0,
            },
          ],
        },
        {
          rule: "V-904",
          version: "1.2",
          source: "warden",
          ms: null,
          checks: [{ id: "V-904", outcome: "unobserved", unobserved_scopes: 0, findings_new: 0, findings_open: 0 }],
        },
      ],
    });
    expect(RuleSummary.parse(out)).toEqual(out);
  });

  it("a check its own rule reports as read nowhere is unobserved, never a run that found nothing", () => {
    const line = (check: string) => ({ rule_id: "V-901", check, met: true, missing: [], scopes_unmet: 0 });
    const gap = { rule_id: "V-901", check_fact: "check", need: "iam.user", status: "ABSENT" } as const;
    const out = ruleSummary({
      run_id: "01J0000000000000000000000A",
      rules: [rule("V-901", ["a", "b", "c"]), rule("V-902")],
      engine: {
        evaluated: ["V-901", "V-902"],
        needs: [line("a"), line("b"), line("c")],
        skipped: [],
        unobserved: [
          { ...gap, check: "b" },
          // One place of a check that read elsewhere is the coverage line's to count.
          { ...gap, check: "c", status: "FAILED", scope: { account: "123456789012" } },
        ],
        errors: [],
      },
      findings: [],
      ms: new Map(),
    });
    expect(out.rules.map((r) => r.checks.map((c) => c.outcome))).toEqual([["ran", "unobserved", "ran"], ["ran"]]);
  });

  it("counts each Region once over the places a need misses and those a limit cut", () => {
    const at = (region: string) => ({ account: "123456789012", region }) as never;
    const own = { rule_id: "V-901", check_fact: "check", need: "iam.user", status: "PARTIAL" } as const;
    const cut = { ...own, reason: "BudgetExhausted" } as const;
    const line = (check: string, scopes_unmet: number) =>
      ({ rule_id: "V-901", check, met: scopes_unmet === 0, missing: [], scopes_unmet }) as const;
    const out = ruleSummary({
      run_id: "01J0000000000000000000000A",
      rules: [rule("V-901", ["apart", "same", "cut", "own"])],
      engine: {
        evaluated: ["V-901"],
        needs: [line("apart", 2), line("same", 2), line("cut", 0), line("own", 1)],
        skipped: [],
        // As the engine lists them: what the needs miss, then what the rule itself reports.
        unobserved: [
          { ...own, check: "apart", scope: at("eu-west-1") },
          { ...own, check: "apart", scope: at("eu-west-2") },
          { ...own, check: "same", scope: at("eu-west-1") },
          { ...cut, check: "same", scope: at("us-east-1") },
          { ...own, check: "own", scope: at("eu-west-1") },
          { ...cut, check: "apart", scope: at("us-east-1") },
          { ...cut, check: "apart", scope: at("us-west-2") },
          { ...cut, check: "apart", scope: at("us-west-2") },
          { ...cut, check: "same", scope: at("us-east-1") },
          { ...cut, check: "cut", scope: at("us-east-1") },
          { ...own, check: "own", scope: at("us-east-1") },
        ],
        errors: [],
      },
      findings: [],
      ms: new Map(),
    });
    expect(out.rules[0]?.checks.map((c) => [c.id, c.unobserved_scopes, c.outcome])).toEqual([
      ["apart", 4, "unobserved"],
      ["same", 2, "unobserved"],
      ["cut", 1, "unobserved"],
      ["own", 1, "unobserved"],
    ]);
  });

  it("refuses free text in any field", () => {
    const ok = ruleSummary({
      run_id: "01J0000000000000000000000A",
      rules: [rule("V-901")],
      engine: { evaluated: ["V-901"], needs: [], skipped: [], unobserved: [], errors: [] },
      findings: [],
      ms: new Map(),
    });
    expect(RuleSummary.safeParse(ok).success).toBe(true);
    const bad = (patch: Record<string, unknown>) =>
      RuleSummary.safeParse({ ...ok, rules: [{ ...ok.rules[0], ...patch }] }).success;
    expect(bad({ rule: "arn:aws:iam::123456789012:role/x" })).toBe(false);
    expect(bad({ source: "someone" })).toBe(false);
    expect(bad({ note: "x" })).toBe(false);
    expect(bad({ checks: [{ ...ok.rules[0]?.checks[0], id: "a name with spaces" }] })).toBe(false);
    expect(bad({ checks: [{ ...ok.rules[0]?.checks[0], outcome: "clean" }] })).toBe(false);
    expect(bad({ checks: [{ ...ok.rules[0]?.checks[0], findings_new: -1 }] })).toBe(false);
  });
});

describe("laneRuleSummary, from the cycle's receipt", () => {
  it("equals the receipt's hits_by_rule, one entry per lane rule, nothing counted again", () => {
    const tally = new ReceiptTally("20261022T101500Z-0a1b2c3d", Date.parse("2026-10-22T10:15:00Z"));
    tally.received(5, 1000);
    for (const id of ["LR-01", "LR-01", "LR-06", "LR-11"]) tally.hit(id);
    const receipt = parseReceipt(serialiseReceipt(tally.finish(Date.parse("2026-10-22T10:16:00Z"))));
    expect(receipt).not.toBeNull();
    if (receipt === null) return;
    const out = laneRuleSummary(receipt);
    expect(LaneRuleSummary.parse(out)).toEqual(out);
    expect(out.cycle_id).toBe(receipt.cycle_id);
    expect(out.rules.map((r) => r.rule)).toEqual([...LANE_RULE_IDS]);
    for (const r of out.rules) {
      expect(r.source).toBe("lane");
      // Lane rules are versioned by the release, not one by one, and the receipt times no rule.
      expect(r.version).toBeNull();
      expect(r.ms).toBeNull();
      expect(r.checks).toEqual([
        {
          id: r.rule,
          outcome: "ran",
          unobserved_scopes: 0,
          findings_new: receipt.hits_by_rule[r.rule] ?? 0,
          findings_open: null,
        },
      ]);
    }
    const total = out.rules.reduce((n, r) => n + (r.checks[0]?.findings_new ?? 0), 0);
    expect(total).toBe(Object.values(receipt.hits_by_rule).reduce((n, v) => n + v, 0));
  });
});

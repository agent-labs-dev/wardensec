import type { LaneReceipt } from "../lane/receipt.js";
import { LANE_RULE_IDS } from "../lane/rules/index.js";
import type { Finding, RunId } from "../model/index.js";
import { stateKeys } from "../model/manifest.js";
import {
  type CheckOutcome,
  type LaneRuleSummary,
  RULE_SUMMARY_SCHEMA_VERSION,
  type RuleSummary,
  type RuleSummaryCheck,
  type RuleSummaryRule,
} from "../model/rule-summary.js";
import { errorInfo } from "../obs/errors.js";
import { RulesUpgradeRecord } from "../rules/custom/upgrade.js";
import { type EngineResult, lineScopes, scopeKeyOf } from "../rules/engine.js";
import { rulesForPacks } from "../rules/index.js";
import type { Rule } from "../rules/types.js";
import type { RunObjectEntry } from "../state/rc.js";
import { compositionOf, instanceStore } from "./composition.js";
import { isOpen } from "./digest.js";
import type { RunArtifacts, StepContext } from "./lifecycle.js";

// The per-run rule summary, runs/<run_id>.rules.json. Derived, never counted again:

export interface RuleSummaryInput {
  readonly run_id: RunId;
  readonly vulnKnowledgeMissing?: boolean;
  // The rules this run ran (its packs), in the order the Rules page lists them.
  readonly rules: readonly Rule[];
  readonly engine: Pick<EngineResult, "needs" | "skipped" | "unobserved" | "evaluated" | "errors">;
  readonly findings: readonly Finding[];
  readonly ms: ReadonlyMap<string, number>;
}

const NEW_STATES: ReadonlySet<Finding["state"]> = new Set(["NEW", "REOPENED"]);

// The check a finding names, by the rule's declared fact; a rule judged whole is its own one check.
function checkOf(rule: Rule, f: Finding): string | undefined {
  if (rule.checks === undefined) return rule.id;
  const v = f.facts[rule.checkFact ?? "check"];
  return typeof v === "string" ? v : undefined;
}

export function ruleSummary(input: RuleSummaryInput): RuleSummary {
  const byRule = new Map<string, Finding[]>();
  for (const f of input.findings) {
    const list = byRule.get(f.rule_id);
    if (list === undefined) byRule.set(f.rule_id, [f]);
    else list.push(f);
  }
  const evaluated = new Set<string>(input.engine.evaluated);
  const errored = new Set<string>(input.engine.errors.map((e) => e.rule_id));
  const rules = input.rules.map((rule): RuleSummaryRule => {
    const ids = rule.checks === undefined ? [rule.id] : rule.checks.map((c) => c.id);
    const findings = byRule.get(rule.id) ?? [];
    const checks = ids.map((id): RuleSummaryCheck => {
      const whole = rule.checks === undefined;
      const line = input.engine.needs.find(
        (n) => n.rule_id === rule.id && (whole ? n.check === undefined : n.check === id),
      );
      const skippedLine = input.engine.skipped.find(
        (s) => s.rule_id === rule.id && (s.check === undefined || s.check === id),
      );
      const skipped = skippedLine !== undefined;
      // A need is judged on the best source that vouches for it, so its line can be met while a limit cut another source
      // the check reads. The rule reports that place itself, and the check is not observed there.
      const gaps = lineScopes(input.engine.unobserved).flatMap((u) =>
        u.rule_id === rule.id && u.check === (whole ? undefined : id) && u.scope !== undefined
          ? [{ place: scopeKeyOf(u.scope), cut: u.reason === "BudgetExhausted" }]
          : [],
      );
      // The engine lists the places a check's needs miss before those its rule reports, so the line's are the first.
      const missed = line?.scopes_unmet ?? 0;
      const counted = new Set([...new Set(gaps.map((g) => g.place))].slice(0, missed));
      const more = new Set(gaps.filter((g) => g.cut && !counted.has(g.place)).map((g) => g.place));
      const unmet = missed + more.size;
      const unread = unmet > 0 || line?.held !== undefined;
      // The rule's own report that the check read nothing in any place (no scope named).
      const nowhere = input.engine.unobserved.some(
        (u) => u.rule_id === rule.id && u.check === id && u.status === "ABSENT" && u.scope === undefined,
      );
      // Not evaluated is skipped. Evaluated with a place unread, or with a fault after evaluation (its own unobserved
      // hook threw, so it cannot say what it read), is unobserved: a quiet check is not a clean one.
      const outcome: CheckOutcome =
        !evaluated.has(rule.id) || skipped
          ? "skipped"
          : errored.has(rule.id) || unread || nowhere
            ? "unobserved"
            : "ran";
      const mine = findings.filter((f) => checkOf(rule, f) === id);
      // A skipped check records the inputs it was missing, so a reader names the input that blocked this check.
      const missing =
        outcome !== "skipped"
          ? []
          : rule.id === "V-046" && input.vulnKnowledgeMissing
            ? ["advisory knowledge"]
            : [...new Set([...(skippedLine?.missing ?? []), ...(line?.missing ?? [])])].slice(0, 16);
      return {
        id,
        ...(missing.length === 0 ? {} : { missing_inputs: missing }),
        outcome,
        unobserved_scopes: unmet,
        findings_new: mine.filter((f) => NEW_STATES.has(f.state)).length,
        findings_open: mine.filter(isOpen).length,
      };
    });
    const ms = input.ms.get(rule.id);
    return {
      rule: rule.id,
      version: rule.version,
      source: "warden",
      ms: ms === undefined || !evaluated.has(rule.id) ? null : Math.round(ms),
      checks,
    };
  });
  return { schema_version: RULE_SUMMARY_SCHEMA_VERSION, run_id: input.run_id, rules };
}

// A lane cycle's summary from its receipt alone: each lane rule ran on every event the cycle admitted, read no scope of
// its own (the receipt's per_scope is the cycle's), and its hits are the receipt's count.
export function laneRuleSummary(receipt: LaneReceipt): LaneRuleSummary {
  return {
    schema_version: RULE_SUMMARY_SCHEMA_VERSION,
    cycle_id: receipt.cycle_id,
    rules: LANE_RULE_IDS.map((id) => ({
      rule: id,
      version: null,
      source: "lane",
      ms: null,
      checks: [
        {
          id,
          outcome: "ran",
          unobserved_scopes: 0,
          findings_new: receipt.hits_by_rule[id] ?? 0,
          findings_open: null,
        },
      ],
    })),
  };
}

export const RULE_SUMMARY_WRITE_FAILED = "RULE_SUMMARY_WRITE_FAILED" as const;

// Persist's call (src/run/steps/persist_post.ts): the run's summary, written once under runs/ and returned as the
// objects-list entry, so the record's chain binds its bytes.
export async function writeRuleSummary(
  ctx: StepContext,
  a: RunArtifacts,
): Promise<(RunObjectEntry & { refused: boolean }) | null> {
  const c = compositionOf(a);
  const engine = c.detection?.engine;
  if (engine === undefined || c.store === null) return null;
  const summary = ruleSummary({
    run_id: ctx.run.run_id,
    vulnKnowledgeMissing: c.knowledge?.record.source === "none",
    rules: rulesForPacks(ctx.run.config.policy.rules.packs),
    engine,
    findings: a.findings,
    ms: c.ruleMs,
  });
  let object: (RunObjectEntry & { refused: boolean }) | null = null;
  try {
    await c.store.putRuleSummary(ctx.run.run_id, summary, (o, outcome) => {
      object = { key: o.key, sha256: o.sha256, bytes: o.bytes, refused: outcome === "refused" };
    });
    ctx.log.info("rules.summary.written", { rules: summary.rules.length });
  } catch (e) {
    ctx.log.error("rules.summary.failed", { code: RULE_SUMMARY_WRITE_FAILED, error: errorInfo(e) });
    return null;
  }
  return object;
}

/**
 * the rules upgrade record of the first run under a field table (rules/custom/upgrade.ts upgradeOnRelease), written
 * once at rules/upgrades/<fields_sha256>.json; null when this run made none. A record another run already wrote is
 * refused and kept, never replaced.
 */
export async function writeRulesUpgrade(
  ctx: StepContext,
  a: RunArtifacts,
): Promise<(RunObjectEntry & { refused: boolean }) | null> {
  const c = compositionOf(a);
  const record = c.rulesUpgrade;
  const store = instanceStore(c);
  if (record === null || store === null) return null;
  let object: (RunObjectEntry & { refused: boolean }) | null = null;
  try {
    await store.putJsonOnce(
      RulesUpgradeRecord,
      stateKeys.rulesUpgrade(store.scope, record.fields_sha256),
      record,
      (o, outcome) => {
        object = { key: o.key, sha256: o.sha256, bytes: o.bytes, refused: outcome === "refused" };
      },
    );
  } catch (e) {
    ctx.log.warn("rules.custom.upgrade_unread", { error: errorInfo(e) });
    return null;
  }
  return object;
}

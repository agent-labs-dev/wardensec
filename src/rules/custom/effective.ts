import { createHash } from "node:crypto";
import { admitValue } from "../../fieldpolicy/finding-value.js";
import { parseUnknown } from "../../json/parse.js";
import type { Facts, Finding, FindingMode, Sev, TemplateId } from "../../model/index.js";
import { FactValue, findingIdFor, TemplateId as TemplateIdSchema } from "../../model/index.js";
import type { Rule, Snapshot } from "../types.js";
import type { CustomEntry, CustomFinding } from "./engine.js";
import { PackRule, Wdc1Rule } from "./types.js";

// (wiring audit 2, A3): the customer rules a run and the lane evaluate, read from the fold, and their findings as board
// findings.

/** What this reads of a fold: its effective policy and where each `rules.custom` change came from. */
export interface CustomRulesFold {
  readonly policy: Readonly<Record<string, unknown>>;
  readonly policy_changes: Readonly<
    Record<string, readonly { readonly change: { readonly subject?: unknown; readonly op?: unknown } }[]>
  >;
  readonly policy_by: Readonly<Record<string, readonly (string | null)[]>>;
}

export type CustomStatus = "shadow" | "live";

export interface EffectiveCustomRules {
  /** The hash of the effective set: a new value means the lane rebuilds its rules. */
  readonly version: string;
  readonly entries: readonly CustomEntry[];
  /** Each rule's signed status: a shadow rule's rows are stored as "would have fired", never posted. */
  readonly status: Readonly<Record<string, CustomStatus>>;
}

const HEX64 = /^[0-9a-f]{64}$/;
const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const SEVERITIES: readonly string[] = ["info", "low", "medium", "high"];

export const NO_CUSTOM_RULES: EffectiveCustomRules = Object.freeze({
  version: sha256("[]"),
  entries: Object.freeze([]),
  status: Object.freeze({}),
});

/** The effective customer rules of a fold; none for a fold that is not there. Never throws. */
export function effectiveCustomRules(fold: CustomRulesFold | null): EffectiveCustomRules {
  const map = fold?.policy["rules.custom"];
  if (fold === null || typeof map !== "object" || map === null || Array.isArray(map)) return NO_CUSTOM_RULES;
  const changes = fold.policy_changes["rules.custom"] ?? [];
  const by = fold.policy_by["rules.custom"] ?? [];
  const entries: CustomEntry[] = [];
  const status: Record<string, CustomStatus> = {};
  const lines: string[] = [];
  for (const id of Object.keys(map).sort()) {
    if (!/^CR-[0-9]{3}$/.test(id)) continue;
    const e = (map as Record<string, unknown>)[id] as Record<string, unknown> | null;
    if (typeof e !== "object" || e === null) continue;
    const { body, body_sha256, severity } = e;
    const st = e.status;
    if (typeof body !== "string" || typeof body_sha256 !== "string" || sha256(body) !== body_sha256) continue;
    if (typeof severity !== "string" || !SEVERITIES.includes(severity) || (st !== "shadow" && st !== "live")) continue;
    let parsed: unknown;
    try {
      parsed = parseUnknown(body);
    } catch {
      continue;
    }
    // The record that made this rule what it is: the last applied change naming it; the body's hash for a rule a
    // genesis carried (it has no record of its own here).
    let enabledBy = body_sha256;
    for (let i = changes.length - 1; i >= 0; i -= 1) {
      if (changes[i]?.change.subject !== id) continue;
      const b = by[i];
      if (typeof b === "string" && HEX64.test(b)) enabledBy = b;
      break;
    }
    entries.push({ body: parsed, provenance: "custom", enabled_by: enabledBy, severity: severity as Sev });
    status[id] = st;
    lines.push(`${id} ${body_sha256} ${st} ${severity} ${enabledBy}`);
  }
  return { version: sha256(lines.join("\n")), entries, status };
}

/** The template a customer rule's finding names: its own `fix`, or the read-only look at what it cites. */
export const CUSTOM_DEFAULT_TEMPLATE: TemplateId = "R-14";

const TITLE = /^[^<>@`\r\n]{1,120}$/;
const FACT_KEY = /^[a-z][a-z0-9_]{0,63}$/;

function ruleBody(entries: readonly CustomEntry[], id: string, pack = false): Wdc1Rule | PackRule | null {
  for (const e of entries) {
    const r = (pack ? PackRule : Wdc1Rule).safeParse(e.body);
    if (r.success && r.data.id === id) return r.data;
  }
  return null;
}

export function customTitle(rule: Wdc1Rule | PackRule, keyed?: (text: string) => string) {
  const title = admitValue(rule.title, "title", keyed);
  return TITLE.test(title)
    ? title
    : admitValue(`${/^P-/.test(rule.id) ? "Vendor pack rule" : "Customer rule"} ${rule.id}`, "title", keyed);
}

/**
 * A customer rule as the engine's registry sees it, so the board's lifecycle, calibration, suppressions and invariants
 * treat its findings as they treat a vendor rule's.
 */
export function customRuleShim(rule: Wdc1Rule | PackRule, title = customTitle(rule)): Rule {
  const fix = TemplateIdSchema.safeParse(rule.fix);
  const shim = {
    id: rule.id,
    version: `${rule.version}.0`,
    title,
    pack: "core",
    mode: [(rule.match.over === "asset" ? "state" : "log") as FindingMode],
    band: [rule.severity, rule.severity],
    sources: [],
    needs: [],
    evaluate: () => [],
    fingerprint: (f: Finding) => f.fingerprint,
    remediation: fix.success ? fix.data : CUSTOM_DEFAULT_TEMPLATE,
    fixtures: { positive: [], negative: [], empty: [] },
  };
  return shim as unknown as Rule;
}

/**
 * A written rule's finding as a board finding (NEW; the lifecycle rewrites its state), or null when not convertible.
 */
export function customBoardFinding(
  cf: CustomFinding,
  entries: readonly CustomEntry[],
  snapshot: Snapshot,
  now: string,
): Finding | null {
  const pack = cf.provenance === "pack";
  if (!(pack ? /^P-[0-9]{3}$/ : /^CR-[0-9]{3}$/).test(cf.rule_id)) return null;
  const rule = ruleBody(entries, cf.rule_id, pack);
  const rec = snapshot.byEid(cf.eid as never);
  if (rule === null || rec === undefined) return null;
  const shim = customRuleShim(rule, cf.title);
  const facts: Facts = {};
  for (const [k, vs] of Object.entries(cf.facts)) {
    const key = k.toLowerCase().replace(/[^a-z0-9_]/g, "_");
    if (!FACT_KEY.test(key) || vs.length !== 1 || !FactValue.safeParse(vs[0]).success) continue;
    facts[key] = vs[0] as Facts[string];
  }
  facts.custom_rule_version = cf.rule_version;
  const f: Finding = {
    finding_id: findingIdFor(cf.fingerprint),
    fingerprint: cf.fingerprint,
    rule_id: cf.rule_id,
    rule_version: shim.version,
    title: shim.title,
    mode: shim.mode[0] as FindingMode,
    pack: "core",
    severity: { floor: cf.severity, ceiling: cf.severity, assigned: cf.severity, reasons: [] },
    state: "NEW",
    first_seen: now,
    last_seen: now,
    age_days: 0,
    account: cf.account,
    resources: [{ handle: rec.resource.handle, type: cf.resource_type, asset_class: rec.asset_class }],
    evidence: [{ ref: rec.eid, fields: [], ahash_at_eval: cf.ahash_at_eval }],
    facts,
    attack: { attck: [...(rule.techniques ?? [])], sources: [] },
    exposure: { internet: false, external_principal: false },
    remediation_template: shim.remediation,
  };
  f.region = cf.region;
  if (cf.cluster !== undefined) f.cluster = cf.cluster;
  return f;
}

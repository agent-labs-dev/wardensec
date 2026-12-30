import { createHash } from "node:crypto";
import { admitValue } from "../../fieldpolicy/finding-value.js";
import { parseUnknown } from "../../json/parse.js";
import type { Facts, Finding, FindingMode, Sev, TemplateId } from "../../model/index.js";
import { FactValue, findingIdFor, ruleMajor, TemplateId as TemplateIdSchema } from "../../model/index.js";
import { canonical } from "../../policy/canonical.js";
import type { Rule, Snapshot } from "../types.js";
import type { CustomEntry, CustomFinding } from "./engine.js";
import { PackRule, Wdc1Rule } from "./types.js";

// (wiring audit 2, A3): the customer rules a run and the lane evaluate, read from the fold, and their findings as board
// findings.

/** What this reads of a fold: its effective policy and where each `rules.custom` change came from. */
export interface CustomRulesFold {
  readonly policy: Readonly<Record<string, unknown>>;
  readonly policy_changes: Readonly<
    Record<
      string,
      readonly { readonly change: { readonly subject?: unknown; readonly op?: unknown; readonly value?: unknown } }[]
    >
  >;
  readonly policy_by: Readonly<Record<string, readonly (string | null)[]>>;
  /** When each record took effect. */
  readonly decisions?: readonly { readonly body_sha256: string; readonly effective_at?: number }[];
  /** Not null when the ledger did not verify in full: what such a fold leaves out says nothing. */
  readonly degraded?: unknown;
}

export type CustomStatus = "shadow" | "live";

/** The written rules known to be enabled, each at its version; null for a version that could not be read. */
export type EnabledVersions = ReadonlyMap<string, number | null>;

/** A rule whose match was replaced under the version it kept: since when the present one runs, and what enabled others. */
export interface RuleEdit {
  /** Epoch milliseconds; null when the time is not known. */
  readonly since: number | null;
  /** The records that enabled the same version with another match. */
  readonly replaced: ReadonlySet<string>;
}

/** The enabled rules of each group; null for a group this run could not read, which says nothing of its rules. */
export interface EnabledWrittenRules {
  readonly custom: EnabledVersions | null;
  readonly pack: EnabledVersions | null;
  /** The customer rules edited without a new version. */
  readonly edits?: ReadonlyMap<string, RuleEdit>;
}

export interface EffectiveCustomRules {
  /** The hash of the effective set: a new value means the lane rebuilds its rules. */
  readonly version: string;
  readonly entries: readonly CustomEntry[];
  /** Each rule's signed status: a shadow rule's rows are stored as "would have fired", never posted. */
  readonly status: Readonly<Record<string, CustomStatus>>;
  /** Every rule the fold enables, one whose body does not evaluate included; null without a fold that verified. */
  readonly enabled: EnabledVersions | null;
  readonly edits: ReadonlyMap<string, RuleEdit>;
}

const HEX64 = /^[0-9a-f]{64}$/;
const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const SEVERITIES: readonly string[] = ["info", "low", "medium", "high"];

export const NO_CUSTOM_RULES: EffectiveCustomRules = Object.freeze({
  version: sha256("[]"),
  entries: Object.freeze([]),
  status: Object.freeze({}),
  enabled: null,
  edits: new Map(),
});

/** The effective customer rules of a fold; none for a fold that is not there. Never throws. */
export function effectiveCustomRules(fold: CustomRulesFold | null): EffectiveCustomRules {
  const map = fold?.policy["rules.custom"];
  if (fold === null) return NO_CUSTOM_RULES;
  const verified = (fold.degraded ?? null) === null;
  if (map === undefined) return { ...NO_CUSTOM_RULES, enabled: verified ? new Map() : null };
  if (typeof map !== "object" || map === null || Array.isArray(map)) return NO_CUSTOM_RULES;
  const enabled = new Map<string, number | null>();
  const changes = fold.policy_changes["rules.custom"] ?? [];
  const by = fold.policy_by["rules.custom"] ?? [];
  const effectiveAt = new Map(fold.decisions?.map((d) => [d.body_sha256, d.effective_at]));
  const edits = new Map<string, RuleEdit>();
  const entries: CustomEntry[] = [];
  const status: Record<string, CustomStatus> = {};
  const lines: string[] = [];
  for (const id of Object.keys(map).sort()) {
    if (!/^CR-[0-9]{3}$/.test(id)) continue;
    enabled.set(id, null);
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
    enabled.set(id, versionIn(parsed));
    const edit = editOf(id, parsed, changes, by, effectiveAt);
    if (edit !== null) edits.set(id, edit);
    entries.push({ body: parsed, provenance: "custom", enabled_by: enabledBy, severity: severity as Sev });
    status[id] = st;
    lines.push(`${id} ${body_sha256} ${st} ${severity} ${enabledBy}`);
  }
  return { version: sha256(lines.join("\n")), entries, status, enabled: verified ? enabled : null, edits };
}

function parsedBody(value: unknown): { body: unknown; sha: string } | null {
  const e = value as { body?: unknown; body_sha256?: unknown } | null | undefined;
  if (typeof e?.body !== "string" || typeof e.body_sha256 !== "string") return null;
  try {
    return { body: parseUnknown(e.body), sha: e.body_sha256 };
  } catch {
    return null;
  }
}

/** What a rule looks for. Its title, severity and tests can change and leave the same rows true. */
function matchDigest(body: unknown): string {
  return sha256(canonical((body as { match?: unknown } | null)?.match ?? null));
}

/** The last time this version of the rule took another match, or null when it never did. */
function editOf(
  id: string,
  body: unknown,
  changes: CustomRulesFold["policy_changes"][string],
  by: readonly (string | null)[],
  effectiveAt: ReadonlyMap<string, number | undefined>,
): RuleEdit | null {
  const version = versionIn(body);
  const digest = matchDigest(body);
  const replaced = new Set<string>();
  let since: number | null = null;
  let edited = false;
  for (let i = changes.length - 1; i >= 0; i -= 1) {
    const change = changes[i]?.change;
    if (change?.subject !== id || change.op === "unset") continue;
    const was = parsedBody(change.value);
    if (was === null || versionIn(was.body) !== version) continue;
    const record = by[i] ?? null;
    if (matchDigest(was.body) !== digest) {
      edited = true;
      replaced.add(record ?? was.sha);
    } else if (!edited) since = (record === null ? undefined : effectiveAt.get(record)) ?? null;
  }
  return edited ? { since, replaced } : null;
}

function versionIn(body: unknown): number | null {
  const v = (body as { version?: unknown } | null)?.version;
  return typeof v === "number" && Number.isInteger(v) ? v : null;
}

/** The rules of a loaded pack, each at its version. */
export function enabledIn(entries: readonly CustomEntry[]): EnabledVersions {
  return new Map(
    entries.flatMap((e) => {
      const id = (e.body as { id?: unknown } | null)?.id;
      return typeof id === "string" ? [[id, versionIn(e.body)] as const] : [];
    }),
  );
}

function groupOf(rule_id: string): "custom" | "pack" | null {
  return /^CR-[0-9]{3}$/.test(rule_id) ? "custom" : /^P-[0-9]{3}$/.test(rule_id) ? "pack" : null;
}

type WrittenRow = Pick<Finding, "rule_id" | "rule_version" | "last_seen" | "facts">;

/**
 * Whether a board row belongs to a written rule that is off, enabled at another version than the one that made it, or
 * given another match since under the same version. Its rule is not there to judge it again, so the row is retired:
 * neither fixed nor unread.
 */
export function retiredRow(f: WrittenRow, enabled: EnabledWrittenRules): boolean {
  const name = groupOf(f.rule_id);
  const group = name === null ? null : enabled[name];
  if (group === null) return false;
  const version = group.get(f.rule_id);
  if (version === undefined) return true;
  if (version === null) return false;
  if (ruleMajor(`${version}.0`) !== ruleMajor(f.rule_version)) return true;
  const edit = name === "custom" ? enabled.edits?.get(f.rule_id) : undefined;
  if (edit === undefined) return false;
  // An event row names the record that enabled its rule; any other row was last made by the match of its time.
  const by = f.facts.custom_enabled_by;
  return typeof by === "string" ? edit.replaced.has(by) : edit.since !== null && Date.parse(f.last_seen) < edit.since;
}

/** Whether a board row belongs to a written rule this run cannot say is on or off, or cannot read the body of. */
export function unreadRow(f: Pick<Finding, "rule_id">, enabled: EnabledWrittenRules | undefined): boolean {
  const name = groupOf(f.rule_id);
  if (name === null) return false;
  const group = enabled?.[name] ?? null;
  return group === null || group.get(f.rule_id) === null;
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

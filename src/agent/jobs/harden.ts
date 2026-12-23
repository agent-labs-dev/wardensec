import { compareRank, type HardenRank, type RankContext, rankOf } from "../../intel/harden-rank.js";
import type { EvidenceStore } from "../../intel/store.js";
import { type ProjectionTable, projectFactModel } from "../../llm/project.js";
import type { VulnFixRecord } from "../../model/agents-result.js";
import type { Finding } from "../../model/finding.js";
import type { FindingId } from "../../model/primitives.js";
import { sha256Hex } from "../../model/primitives.js";
import type { RuleDraftCondition, RuleDraftStructure } from "../../model/rule-draft.js";
import { FIELD_TABLE, type FieldTable, fieldOf, RECEIVABLE_CALLS } from "../../rules/custom/fields.js";
import { relationOf } from "../../rules/custom/relations.js";
import { admits } from "../../rules/custom/validate.js";
import type { TurnMode } from "../credentials.js";
import { buildPayload } from "../payload.js";
import type { AgentRun, ItemResult } from "../runtime.js";
import type { ProposalDraft } from "../turn.js";
import type { CasePortRouter, CaseToolPorts } from "./investigate.js";
import type { SuppressionProposal } from "./triage.js";

// HARDEN (A1.9): proposal rows a keeper may sign, ranked by code and never applied by Warden.

export const HARDEN_CANDIDATES_MAX = 24;
export const HARDEN_ROWS_MAX = 32;
export const HARDEN_DROP_REASONS = [
  "unknown_template",
  "uncovered",
  "not_candidate",
  "unknown_setting",
  "not_tighter",
  "no_replay",
  "no_predicate",
  "not_harden",
  "duplicate",
  "draft_unconfirmed",
] as const;
export type HardenDropReason = (typeof HARDEN_DROP_REASONS)[number];

export type HardenKind = "posture.fix" | "rule.tighten" | "rule.instance" | "suppression" | "rule.draft";

export interface HardenRow {
  readonly id: string;
  readonly kind: HardenKind;
  // "chat": a row code drafted at a keeper's ask, never from a model's words.
  readonly provenance: "model" | "chat";
  readonly findings: readonly FindingId[];
  readonly rank: HardenRank;
  readonly template?: string;
  readonly setting?: string;
  readonly value?: number;
  // rule.tighten: the findings code's replay says the tightened setting would have raised.
  readonly replay_count?: number;
  readonly rule?: string;
  // suppression: the subject as its keyed hash.
  readonly subject_h?: string;
  readonly expires_days?: number;
  readonly contested?: boolean;
  // rule.draft: the typed structure the wizard opens at step 2.
  readonly rule_draft?: RuleDraftStructure;
  // The closed kinds of the counter-facts code confirmed; only on a contested suppression.
  readonly counter?: readonly string[];
  // a vulnerability template's typed fix, filled by code from the unit's matches (run/agents/step.ts withVulnFix).
  readonly vuln_fix?: VulnFixRecord;
}

function condsConfirmed(table: FieldTable, over: string, conds: readonly RuleDraftCondition[]): boolean {
  return conds.every((c) => {
    const f = fieldOf(table, over as never, c.field);
    return f !== undefined && admits(f, c.op);
  });
}

/** Whether code confirms a draft's structure against the field table. Pure. */
export function ruleDraftConfirmed(d: RuleDraftStructure, table: FieldTable = FIELD_TABLE): boolean {
  if (d.over === "asset") {
    if (d.asset_kind === undefined || d.calls !== undefined) return false;
    if (table.kinds[d.asset_kind as keyof typeof table.kinds] === undefined) return false;
    if (!condsConfirmed(table, d.asset_kind, d.conds)) return false;
    if (d.join === undefined) return true;
    const rel = relationOf(d.join.via);
    return rel !== undefined && rel.from === d.asset_kind && condsConfirmed(table, rel.to, d.join.conds);
  }
  if (d.asset_kind !== undefined || d.join !== undefined || d.calls === undefined) return false;
  if (!d.calls.every((c) => RECEIVABLE_CALLS.includes(c))) return false;
  return condsConfirmed(table, "event", d.conds);
}

// The fix templates, as the step hands them over from src/render/fix-templates.ts (L3).
export interface FixCatalog {
  readonly ids: readonly string[];
  covers(template: string, f: Finding): boolean;
}

// The settings a tightening may move, and code's replay of a value over the stored history.
export interface TightenCatalog {
  readonly settings: readonly string[];
  // Whether `value` is inside the setting's signed range and tighter than what is in force.
  tighter(setting: string, value: number): boolean;
  // How many more findings the tightened value would have raised over the last 30 days, or null when code cannot say.
  replay(setting: string, value: number): number | null;
}

const OPEN: ReadonlySet<string> = new Set(["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN"]);
const POSTURE: ReadonlySet<string> = new Set(["state", "diff"]);

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** The open posture findings HARDEN looks at, in code's order, at most HARDEN_CANDIDATES_MAX. */
export function hardenCandidates(store: EvidenceStore, ctx: RankContext): Finding[] {
  return [...store.findings.values()]
    .filter((f) => POSTURE.has(f.mode) && OPEN.has(f.state))
    .map((f) => ({ f, r: rankOf([f], ctx) }))
    .sort((a, b) => compareRank(a.r, b.r, a.f.finding_id, b.f.finding_id))
    .slice(0, HARDEN_CANDIDATES_MAX)
    .map((x) => x.f);
}

const rowId = (parts: readonly unknown[]): string => sha256Hex(JSON.stringify(parts));

/** Code's admission of one HARDEN turn's proposals. */
export function admitHarden(
  proposals: readonly ProposalDraft[],
  candidates: readonly Finding[],
  fixes: FixCatalog,
  tighten: TightenCatalog,
  rank: RankContext,
): { rows: HardenRow[]; drops: Partial<Record<HardenDropReason, number>> } {
  const byId = new Map(candidates.map((f) => [f.finding_id as string, f]));
  const rows: HardenRow[] = [];
  const seen = new Set<string>();
  const drops: Partial<Record<HardenDropReason, number>> = {};
  const drop = (r: HardenDropReason): void => {
    drops[r] = (drops[r] ?? 0) + 1;
  };
  const keep = (row: HardenRow): void => {
    if (seen.has(row.id)) {
      drop("duplicate");
      return;
    }
    seen.add(row.id);
    rows.push(row);
  };
  for (const p of proposals) {
    switch (p.kind) {
      case "posture.fix": {
        if (!fixes.ids.includes(p.template)) {
          drop("unknown_template");
          break;
        }
        const members = [...new Set(p.findings)].sort(cmp).map((id) => byId.get(id));
        if (members.some((f) => f === undefined)) {
          drop("not_candidate");
          break;
        }
        const fs = members as Finding[];
        if (!fs.every((f) => fixes.covers(p.template, f))) {
          drop("uncovered");
          break;
        }
        const ids = fs.map((f) => f.finding_id);
        keep({
          id: rowId(["posture.fix", p.template, ids]),
          kind: "posture.fix",
          provenance: "model",
          findings: ids,
          rank: rankOf(fs, rank),
          template: p.template,
        });
        break;
      }
      case "rule.tighten": {
        if (!tighten.settings.includes(p.setting)) {
          drop("unknown_setting");
          break;
        }
        if (!tighten.tighter(p.setting, p.value)) {
          drop("not_tighter");
          break;
        }
        const replay = tighten.replay(p.setting, p.value);
        if (replay === null) {
          drop("no_replay");
          break;
        }
        keep({
          id: rowId(["rule.tighten", p.setting, p.value]),
          kind: "rule.tighten",
          provenance: "model",
          findings: [],
          rank: { jewels: 0, internet: false, external_principal: false, exploit: false, oldest: "" },
          setting: p.setting,
          value: p.value,
          replay_count: replay,
          rule: p.rule,
        });
        break;
      }
      case "rule.instance":
        drop("no_predicate");
        break;
      case "suppression":
        drop("not_harden");
        break;
      case "rule.draft": {
        const { kind: _k, because: _b, ...structure } = p;
        if (!ruleDraftConfirmed(structure)) {
          drop("draft_unconfirmed");
          break;
        }
        keep({
          id: rowId(["rule.draft", structure]),
          kind: "rule.draft",
          provenance: "model",
          findings: [],
          rank: { jewels: 0, internet: false, external_principal: false, exploit: false, oldest: "" },
          rule_draft: structure,
        });
        break;
      }
    }
  }
  return { rows, drops };
}

/** TRIAGE's suppression proposals as HARDEN rows, ranked by the findings they would quiet. */
export function suppressionRows(
  proposals: readonly SuppressionProposal[],
  store: EvidenceStore,
  rank: RankContext,
  keyOf: (handle: string) => string | undefined,
): HardenRow[] {
  const out: HardenRow[] = [];
  for (const p of proposals) {
    const subject = keyOf(p.subject);
    if (subject === undefined) continue;
    const members = [...store.findings.values()].filter(
      (f) => f.rule_id === p.rule_id && f.resources.some((r) => r.handle === p.subject),
    );
    out.push({
      id: rowId(["suppression", p.rule_id, subject, p.expires_days]),
      kind: "suppression",
      provenance: "model",
      findings: members.map((f) => f.finding_id).sort(cmp),
      rank: rankOf(members, rank),
      rule: p.rule_id,
      subject_h: subject,
      expires_days: p.expires_days,
      contested: p.contested,
      ...(p.counter.length === 0 ? {} : { counter: [...new Set(p.counter.map((c) => c.kind))].sort(cmp) }),
    });
  }
  return out;
}

export interface HardenDeps {
  readonly run: AgentRun;
  readonly router: CasePortRouter;
  readonly store: EvidenceStore;
  readonly table: ProjectionTable;
  readonly principals: number;
  readonly rng: () => number;
  // The hunt role's model (4.6: HUNT and HARDEN), or null.
  readonly model: { readonly model: string; readonly mode: TurnMode } | null;
  readonly tools: () => CaseToolPorts;
  readonly fixes: FixCatalog;
  readonly tighten: TightenCatalog;
  readonly rank: RankContext;
}

export interface HardenOutcome {
  readonly rows: readonly HardenRow[];
  readonly drops: Partial<Record<HardenDropReason, number>>;
  readonly result: Pick<ItemResult, "stop" | "turns" | "transcript_sha256"> | null;
}

/** One HARDEN item over the tick's candidates. Never throws for a port's failure. */
export async function hardenItem(deps: HardenDeps): Promise<HardenOutcome> {
  const candidates = hardenCandidates(deps.store, deps.rank);
  if (deps.model === null || deps.run.tripped || candidates.length === 0) return { rows: [], drops: {}, result: null };
  const payload = buildPayload({
    job: "harden",
    store: deps.store,
    table: deps.table,
    principals: deps.principals,
    findings: candidates,
    entities: [...new Set(candidates.flatMap((f) => f.resources.map((r) => r.handle as string)))]
      .sort(cmp)
      .slice(0, 64),
    // Each candidate as a statement the proposals' `because` may cite (s1.., in code's order).
    statements: candidates.map((f) =>
      projectFactModel("finding", { finding: f.finding_id, exposure: f.exposure, age_days: f.age_days }, deps.table),
    ),
    rng: deps.rng,
  });
  const tools = deps.tools();
  const release = deps.router.use({
    query: (q, closure) => tools.query(q, closure).catch(() => ({ ok: false }) as const),
    read: (r, closure) => tools.read(r, closure).catch(() => ({ ok: false }) as const),
    // HARDEN proposes; it asserts no fact, so no claim of its own is confirmed.
    check: () => Promise.resolve({ confirmed: false }),
  });
  let result: ItemResult;
  try {
    result = await deps.run.item({
      job: "harden",
      role: "hunt",
      model: deps.model.model,
      mode: deps.model.mode,
      payload,
      templates: new Set(deps.fixes.ids),
      settings: new Set(deps.tighten.settings),
    });
  } finally {
    release();
  }
  const admitted = admitHarden(result.output.proposals, candidates, deps.fixes, deps.tighten, deps.rank);
  return {
    ...admitted,
    result: { stop: result.stop, turns: result.turns, transcript_sha256: result.transcript_sha256 },
  };
}

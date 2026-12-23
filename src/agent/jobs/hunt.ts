import { fingerprintKey, fingerprintOf } from "../../intel/fingerprint.js";
import {
  type EarlierCase,
  LEAD_REFS_MAX,
  type Lead,
  type LeadBarResult,
  leadBar,
  leadKey,
  leadKindOf,
  linkEarlier,
} from "../../intel/leads.js";
import type { OddityRow } from "../../intel/oddities.js";
import type { EvidenceStore } from "../../intel/store.js";
import { type ProjectionTable, projectFactModel } from "../../llm/project.js";
import { type KeyedHash, sha256Hex, type Tid } from "../../model/primitives.js";
import type { TurnMode } from "../credentials.js";
import { buildPayload, referencesIn } from "../payload.js";
import { REFUTER_REPLY_MAX_BYTES } from "../refute.js";
import type { AgentRun, ItemResult } from "../runtime.js";
import { type CasePortRouter, type CaseToolPorts, type ClaimChecker, InvestigateChecks } from "./investigate.js";
import { TriageRefuterReply } from "./triage.js";

// HUNT (A1.8): what no rule names, looked for over code's oddity set, never by free reading.

export interface HuntRefuterInput {
  readonly argue: "lead";
  readonly kind: Lead["kind"];
  // The confirmed statements, as their claims (handles, never names).
  readonly statements: readonly unknown[];
  readonly closure: readonly string[];
}

export interface HuntDeps {
  readonly run: AgentRun;
  readonly router: CasePortRouter;
  readonly store: EvidenceStore;
  readonly table: ProjectionTable;
  readonly principals: number;
  readonly rng: () => number;
  // The hunt role's signed model, or null when it has none.
  readonly model: { readonly model: string; readonly mode: TurnMode } | null;
  // Queries and the closed follow-up reads, never targeted.
  readonly tools: () => CaseToolPorts;
  // The refuter role's one call, or null: the lead then stands as the bar left it, and the refuter is said to be off.
  readonly refuter: { converse(input: HuntRefuterInput): Promise<unknown> } | null;
  // Earlier cases from 30 days of memory, for linking.
  readonly earlier: readonly EarlierCase[];
  // A run handle to its keyed hash: a lead keeps only stable ids.
  readonly keyOf: (handle: string) => KeyedHash | undefined;
  readonly checker?: ClaimChecker;
}

export interface HuntOutcome {
  readonly lineage: string;
  readonly lead: Lead | null;
  readonly bar: LeadBarResult | null;
  readonly refuter_off: boolean;
  readonly confirmed: number;
  readonly result: Pick<ItemResult, "stop" | "turns" | "transcript_sha256"> | null;
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function bytesOf(v: unknown): number | null {
  try {
    const s = JSON.stringify(v);
    return s === undefined ? null : Buffer.byteLength(s, "utf8");
  } catch {
    return null;
  }
}

/** The row's facts as the model sees them: its oddity kinds, refs, tier, depth and the calls' bucket. */
function rowModel(row: OddityRow, table: ProjectionTable) {
  return projectFactModel(
    "oddity",
    { kinds: [...row.kinds], refs: [...row.refs], tier: row.tier, depth: row.depth, calls: row.calls },
    table,
  );
}

/** The lineage keys and tooling hashes of the row's calls: what memory links earlier cases by. */
export function rowIdentity(row: OddityRow, store: EvidenceStore): { lineage_keys: string[]; tooling: string[] } {
  const keys = new Set<string>();
  const tools = new Set<string>();
  for (const t of row.refs) {
    const e = store.events.get(t);
    if (e === undefined) continue;
    if (e.principal.access_key_h !== undefined) keys.add(`credential_lineage:${e.principal.access_key_h}`);
    const f = fingerprintOf(e);
    if (f !== undefined) tools.add(sha256Hex(fingerprintKey(f)));
  }
  return { lineage_keys: [...keys].sort(cmp), tooling: [...tools].sort(cmp) };
}

/** One oddity row's hunt. Never throws for a port's failure. */
export async function huntRow(row: OddityRow, deps: HuntDeps): Promise<HuntOutcome> {
  const none = { lineage: row.lineage, lead: null, bar: null, refuter_off: false, confirmed: 0, result: null };
  if (deps.model === null || deps.run.tripped) return none;
  const payload = buildPayload({
    job: "hunt",
    store: deps.store,
    table: deps.table,
    principals: deps.principals,
    findings: [],
    entities: [row.principal, ...row.refs].slice(0, LEAD_REFS_MAX),
    statements: [rowModel(row, deps.table)],
    rng: deps.rng,
  });
  const checks = new InvestigateChecks(deps.store, deps.table, payload.closure, payload.statements.size, deps.checker);
  const tools = deps.tools();
  const release = deps.router.use({
    query: async (q, closure) => checks.saw(await tools.query(q, closure).catch(() => ({ ok: false }) as const)),
    read: async (r, closure) => checks.saw(await tools.read(r, closure).catch(() => ({ ok: false }) as const)),
    check: async (claim) => checks.check(claim),
  });
  let result: ItemResult;
  try {
    result = await deps.run.item({
      job: "hunt",
      role: "hunt",
      model: deps.model.model,
      mode: deps.model.mode,
      payload,
    });
  } finally {
    release();
  }
  const kept = new Set(result.output.statements.map((s) => s.id));
  const statements = checks
    .recorded()
    .filter((r) => kept.has(r.id))
    .map((r) => r.statement);
  const outcome = { stop: result.stop, turns: result.turns, transcript_sha256: result.transcript_sha256 };
  const first = leadBar({ statements, confirmed_counters: [] });
  if (!first.passed) return { ...none, bar: first, confirmed: statements.length, result: outcome };

  const kinds = new Set(statements.map((s) => s.claim.t));
  const kind = leadKindOf([...kinds], row.kinds);
  // The refuter's one turn: counters only, each checked by code; a confirmed one demotes the lead.
  let refuterOff = deps.refuter === null;
  const counters: string[] = [];
  if (deps.refuter !== null) {
    let raw: unknown = null;
    try {
      raw = await deps.refuter.converse({
        argue: "lead",
        kind,
        statements: statements.map((s) => s.claim),
        closure: [...checks.closure].sort(cmp),
      });
    } catch {
      raw = null;
    }
    const size = bytesOf(raw);
    const reply =
      raw === null || size === null || size > REFUTER_REPLY_MAX_BYTES ? null : TriageRefuterReply.safeParse(raw);
    if (reply === null || !reply.success) refuterOff = true;
    else {
      for (const c of reply.data.counter) {
        if (!("claim" in c)) continue;
        if (![...referencesIn(c.claim)].every((r) => checks.closure.has(r))) continue;
        if (checks.probe(c.claim).confirmed) counters.push(c.claim.t);
      }
    }
  }
  const bar = leadBar({ statements, confirmed_counters: counters });
  if (!bar.passed) return { ...none, bar, refuter_off: refuterOff, confirmed: statements.length, result: outcome };

  const id = rowIdentity(row, deps.store);
  const principal = deps.keyOf(row.principal);
  const refs = new Set<Tid>(row.refs);
  for (const s of statements) for (const c of s.cites) if (c.ref.startsWith("t/")) refs.add(c.ref as Tid);
  const lead: Lead = {
    key: leadKey(row.lineage),
    kind,
    lineage_keys: id.lineage_keys,
    principals: principal === undefined ? [] : [principal],
    refs: [...refs].sort(cmp).slice(0, LEAD_REFS_MAX),
    claim_kinds: [...kinds].sort(cmp),
    statements: statements.length,
    linked: linkEarlier(id, deps.earlier),
    last_at: row.last_at,
  };
  return { lineage: row.lineage, lead, bar, refuter_off: refuterOff, confirmed: statements.length, result: outcome };
}

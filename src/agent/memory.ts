import type { z } from "zod";
import type { CaseStatus } from "../intel/casefile.js";
import {
  type AccusedKey,
  AgentMemory,
  CaseSummary,
  type CodeOnlyMark,
  carryAccused,
  carryCodeOnly,
  Disposition,
  MEMORY_LIMITS,
  MemoryStatement,
  MemoryVerdict,
  Refuted,
  RouteProofMark,
} from "../model/agent-memory.js";
import { sha256Hex } from "../model/primitives.js";
import type {
  CounterNote,
  HistoryFact,
  SuppressionProposal,
  TriageMemoryEntry,
  TriageStatement,
  TriageUnit,
  TriageVerdict,
} from "./jobs/triage.js";

// Agent memory across runs: what the agents build into the run's memory, and how TRIAGE reads a stored verdict back.

export {
  type AccusedKey,
  AgentMemory,
  type CodeOnlyMark,
  carryAccused,
  carryCodeOnly,
  encodeAgentMemory,
  MEMORY_LIMITS,
  RouteProofMark,
} from "../model/agent-memory.js";

export interface CaseSummaryInput {
  readonly case_id: string;
  readonly actors: readonly string[];
  readonly lineage_keys: readonly string[];
  // Tooling fingerprint keys (src/intel/fingerprint.ts fingerprintKey); stored as their SHA-256.
  readonly tooling: readonly string[];
  readonly outcome: CaseStatus;
}

export interface MemoryInput {
  readonly run_id: string;
  // The run's UTC day, yyyy-mm-dd: the day a newly accused key is first accused.
  readonly day: string;
  readonly verdicts: readonly { readonly verdict: TriageVerdict; readonly statements: readonly TriageStatement[] }[];
  // TRIAGE's proposals: the contested ones are kept as refuted.
  readonly proposals: readonly SuppressionProposal[];
  readonly cases: readonly CaseSummaryInput[];
  // A keeper's signed dispositions this run: subject as the run's handle, and the decision's hash.
  readonly dispositions: readonly {
    readonly rule_id: string;
    readonly subject: string;
    readonly decision_sha256: string;
  }[];
  // Lineage keys accused this run, and the previous memory's accused keys to carry.
  readonly accused: readonly string[];
  readonly accused_prev: readonly AccusedKey[];
  // Case ids this run kept code-only (INT 3.3), and the earlier memories' ids to carry.
  readonly code_only: readonly string[];
  readonly code_only_prev: readonly CodeOnlyMark[];
  // A run handle to its keyed hash (the store's handles); undefined when it names nothing stable.
  readonly resolve: (handle: string) => string | undefined;
}

const sha256 = (s: string): string => sha256Hex(s);
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const ok = <S extends z.ZodType>(schema: S, v: unknown): v is z.output<S> => schema.safeParse(v).success;

function memoryStatement(s: TriageStatement, resolve: MemoryInput["resolve"]): z.output<typeof MemoryStatement> | null {
  const v = s.kind === "keeper_disposition" ? { ...s, subject: resolve(s.subject) } : s;
  const r = MemoryStatement.safeParse(v);
  return r.success ? r.data : null;
}

/** The run's memory from what code decided. */
export function buildAgentMemory(input: MemoryInput): AgentMemory {
  const verdicts = input.verdicts.slice(0, MEMORY_LIMITS.verdicts).flatMap(({ verdict, statements }) => {
    const st = statements.map((s) => memoryStatement(s, input.resolve));
    if (st.some((s) => s === null) || st.length > MEMORY_LIMITS.statements) return [];
    const v = {
      unit_key: verdict.unit_key,
      finding_set_sha256: verdict.finding_set_sha256,
      call: verdict.call,
      because: [...verdict.because],
      fact: verdict.fact,
      contested: verdict.contested,
      counter: verdict.counter.map((c) => ({ kind: c.kind })),
      statements: st,
    };
    return ok(MemoryVerdict, v) ? [v] : [];
  });
  const refuted = input.proposals
    .filter((p) => p.contested)
    .flatMap((p) => {
      const r = {
        unit_key: p.unit_key,
        rule_id: p.rule_id,
        subject_h: input.resolve(p.subject),
        counter: p.counter.map((c) => ({ kind: c.kind })),
      };
      return ok(Refuted, r) ? [r] : [];
    })
    .slice(0, MEMORY_LIMITS.refuted);
  const dispositions = input.dispositions
    .flatMap((d) => {
      const r = { rule_id: d.rule_id, subject_h: input.resolve(d.subject), decision_sha256: d.decision_sha256 };
      return ok(Disposition, r) ? [r] : [];
    })
    .slice(0, MEMORY_LIMITS.dispositions);
  const cases = input.cases
    .flatMap((c) => {
      const r = {
        case_id: c.case_id,
        actors: [...new Set(c.actors)].sort(cmp).slice(0, MEMORY_LIMITS.case_actors),
        lineage_keys: [...new Set(c.lineage_keys)].sort(cmp).slice(0, MEMORY_LIMITS.case_keys),
        tooling: [...new Set(c.tooling.map(sha256))].sort(cmp).slice(0, MEMORY_LIMITS.case_tooling),
        outcome: c.outcome,
      };
      return ok(CaseSummary, r) ? [r] : [];
    })
    .slice(0, MEMORY_LIMITS.cases);
  return AgentMemory.parse({
    v: 1,
    run_id: input.run_id,
    day: input.day,
    verdicts,
    cases,
    refuted,
    dispositions,
    accused: carryAccused(input.accused_prev, input.accused, input.day),
    code_only: carryCodeOnly(input.code_only_prev, input.code_only, input.day),
  });
}

export function withRouteProof(m: AgentMemory, mark: RouteProofMark): AgentMemory {
  return AgentMemory.parse({ ...m, route_proof: RouteProofMark.parse(mark) });
}

export function routeProofOf(memories: readonly AgentMemory[]): RouteProofMark | null {
  for (const m of memories) if (m.route_proof !== undefined) return m.route_proof;
  return null;
}

// ---- reuse ----

function verdictOf(v: MemoryVerdict): TriageVerdict {
  return {
    unit_key: v.unit_key,
    finding_set_sha256: v.finding_set_sha256,
    call: v.call,
    because: [...v.because],
    fact: v.fact as HistoryFact | null,
    contested: v.contested,
    counter: v.counter.map((c): CounterNote => ({ kind: c.kind })),
  };
}

/**
 * The newest stored verdict for a unit, as TRIAGE's reuse reads it (triage.ts reuseVerdict re-checks the finding-set
 * hash and every statement in code). null when no memory holds one.
 */
export function memoryEntryFor(memories: readonly AgentMemory[], unit: TriageUnit): TriageMemoryEntry | null {
  for (const m of memories) {
    const v = m.verdicts.find((x) => x.unit_key === unit.key);
    if (v === undefined) continue;
    return {
      unit_key: v.unit_key,
      finding_set_sha256: v.finding_set_sha256,
      verdict: verdictOf(v),
      statements: v.statements as TriageStatement[],
    };
  }
  return null;
}

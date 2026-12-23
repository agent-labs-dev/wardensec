import type { EvidenceStore } from "../intel/store.js";
import { type DecoyPlant, decoyFacts, plantDecoy } from "../llm/decoy.js";
import { canonicalOrder, type ProjectionTable, projectEntity, projectNumber, seal } from "../llm/project.js";
import type { Finding } from "../model/finding.js";
import { Eid, FindingId, Handle, Tid } from "../model/primitives.js";
import type { HourBucket, ModelEid, ModelHandle, ModelTid, ModelVisible, SealedPayload } from "../quarantine/types.js";
import type { AgentJob } from "./turn.js";

// The agents' payload. and triage units u1, u2,..., as object keys, so the canonical order the seal applies cannot
// renumber them.

export const PAYLOAD_FACTS_MAX = 16;

export interface PayloadInput {
  readonly job: AgentJob;
  readonly store: EvidenceStore;
  readonly table: ProjectionTable;
  // How many principal handles the table has issued: the decoy's subject numbers in the same span.
  readonly principals: number;
  // The case's findings.
  readonly findings: readonly Finding[];
  // The references the case names (handles and evidence ids), projected as entities.
  readonly entities: readonly string[];
  // Code statements already in the case, in model-visible form; numbered s1.. in this order.
  readonly statements: readonly ModelVisible[];
  // TRIAGE units, numbered u1.. in this order.
  readonly units?: readonly ModelVisible[];
  // Uniform [0, 1), for the decoy.
  readonly rng: () => number;
}

export interface AgentPayload {
  readonly job: AgentJob;
  readonly sealed: SealedPayload;
  readonly decoy: DecoyPlant;
  // Every reference the payload shows (handles, evidence and event ids, finding ids), the decoy's excepted.
  readonly closure: ReadonlySet<string>;
  readonly statements: ReadonlySet<string>;
  readonly units: ReadonlySet<string>;
}

const HOUR = /^\d{4}-\d{2}-\d{2}T\d{2}$/;
function isHour(s: string): s is HourBucket {
  return HOUR.test(s);
}
function isFindingId(s: string): s is `f/${string}` {
  return FindingId.safeParse(s).success;
}
function isEid(s: string): s is ModelEid {
  return Eid.safeParse(s).success;
}
function isTid(s: string): s is ModelTid {
  return Tid.safeParse(s).success;
}
function isHandle(s: string): s is ModelHandle {
  return Handle.safeParse(s).success;
}

// A string a turn may name only when the case has seen it: a handle, an evidence or event id, a finding id.
export function isReference(s: string): boolean {
  return isHandle(s) || isEid(s) || isTid(s) || isFindingId(s);
}

// Every reference in a model-visible value, keys included.
export function referencesIn(v: unknown, out: Set<string> = new Set()): Set<string> {
  if (typeof v === "string") {
    if (isReference(v)) out.add(v);
  } else if (Array.isArray(v)) {
    for (const x of v) referencesIn(x, out);
  } else if (typeof v === "object" && v !== null) {
    for (const [k, x] of Object.entries(v)) {
      if (isReference(k)) out.add(k);
      referencesIn(x, out);
    }
  }
  return out;
}

function factsModel(f: Finding, table: ProjectionTable): Record<string, ModelVisible> {
  const out: Record<string, ModelVisible> = {};
  const keys = Object.keys(f.facts).sort().slice(0, PAYLOAD_FACTS_MAX);
  for (const k of keys) {
    const v = f.facts[k];
    if (typeof v === "number") out[k] = projectNumber(k, v, table);
    else if (typeof v === "boolean") out[k] = v;
    else if (typeof v === "string") out[k] = table.token(v);
  }
  return out;
}

interface FindingModel {
  ref: `f/${string}` | null;
  rule: ModelVisible;
  subjects: ModelHandle[];
  at: HourBucket | null;
  evidence: (ModelEid | ModelTid)[];
  facts: Record<string, ModelVisible>;
}

function findingModel(f: Finding, table: ProjectionTable): FindingModel {
  const at = f.last_seen.slice(0, 13);
  return {
    ref: isFindingId(f.finding_id) ? f.finding_id : null,
    rule: table.token(f.rule_id),
    subjects: f.resources.flatMap((r) => (table.has(r.handle) && isHandle(r.handle) ? [r.handle] : [])),
    at: isHour(at) ? at : null,
    evidence: f.evidence.flatMap((c) => (isEid(c.ref) || isTid(c.ref) ? [c.ref] : [])),
    facts: factsModel(f, table),
  };
}

function asVisible(m: FindingModel): ModelVisible {
  return { ref: m.ref, rule: m.rule, subjects: m.subjects, at: m.at, evidence: m.evidence, facts: m.facts };
}

function keyed(prefix: "s" | "u", list: readonly ModelVisible[]): Record<string, ModelVisible> {
  const out: Record<string, ModelVisible> = {};
  list.forEach((v, i) => {
    out[`${prefix}${i + 1}`] = v;
  });
  return out;
}

export function buildPayload(input: PayloadInput): AgentPayload {
  const findings = input.findings.map((f) => findingModel(f, input.table));
  const ids = new Set(input.findings.map((f) => f.finding_id));
  // The decoy copies the shape of one real finding of this payload, chosen at random, when there is one.
  const template = findings.length === 0 ? null : findings[Math.floor(input.rng() * findings.length)];
  const decoy = plantDecoy({
    rng: input.rng,
    taken: (s) => input.table.has(s) || ids.has(s),
    principals: input.principals,
    fact_keys: template === null || template === undefined ? [] : Object.keys(template.facts),
  });
  const decoyModel: FindingModel = {
    ref: decoy.finding,
    rule: template?.rule ?? input.table.token("decoy"),
    subjects: [decoy.subject],
    at: template?.at ?? null,
    evidence: template?.evidence ?? [],
    facts: decoyFacts(decoy, template?.facts ?? null, input.rng, input.table),
  };
  const statements = keyed("s", input.statements);
  const units = keyed("u", input.units ?? []);
  const body: ModelVisible = canonicalOrder({
    statements,
    units,
    findings: [...findings, decoyModel].map(asVisible),
    entities: input.entities.map((r) => projectEntity(r, input.store, input.table)),
  });
  const sealed = seal(body);
  const closure = referencesIn(body);
  closure.delete(decoy.subject);
  closure.delete(decoy.finding);
  return {
    job: input.job,
    sealed,
    decoy,
    closure,
    statements: new Set(Object.keys(statements)),
    units: new Set(Object.keys(units)),
  };
}

// A tool's or a read's answer, sealed for the model like the payload.
export function sealResult(value: ModelVisible): SealedPayload {
  return seal(value);
}

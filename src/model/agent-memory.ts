import canonicalize from "canonicalize";
import { z } from "zod";
import { AGGREGATE_WINDOW_DAYS } from "./aggregates.js";
import { RuleId } from "./finding.js";
import { IsoDate, KeyedHash, RunId, Sha256Hex, Tid } from "./primitives.js";

// The agents' memory across runs: the record one run leaves, its closed shape and its bytes.

export const MEMORY_LIMITS = Object.freeze({
  read_days: AGGREGATE_WINDOW_DAYS,
  accused_days: 400,
  code_only_days: 400,
  read_max: 200,
  bytes_max: 1024 * 1024,
  verdicts: 40,
  because: 8,
  counter: 4,
  statements: 32,
  cases: 64,
  case_actors: 64,
  case_keys: 64,
  case_tooling: 16,
  refuted: 160,
  dispositions: 256,
  accused: 4096,
  code_only: 1024,
});

// Mirrors: intel/claims.ts CLAIM_STATUSES, intel/casefile.ts CASE_STATUSES, intel/check/seen_before.ts
// SEEN_BEFORE_DIMENSIONS, agent/turn.ts TriageCall's calls and first_use's dimensions, and the counter kinds (a
// PlannerClaim type, or `query`).
export const MEMORY_CLAIM_STATUSES = ["confirmed", "rejected", "undecidable"] as const;
export const MEMORY_CASE_STATUSES = ["active_attack", "suspected", "contained", "closed"] as const;
export const MEMORY_SEEN_DIMENSIONS = ["network", "fingerprint"] as const;
export const MEMORY_CALLS = ["matches_history", "needs_look", "part_of_case", "escalate"] as const;
export const MEMORY_FIRST_USE_DIMENSIONS = [
  "network",
  "service",
  "region",
  "hour_of_week",
  "ua_class",
  "tier",
] as const;
export const MEMORY_COUNTER_KINDS = [
  "did",
  "attempted",
  "minted",
  "session_of",
  "same_actor",
  "same_source",
  "precedes",
  "first_use",
  "from_outside",
  "not_deployer",
  "escalates",
  "followed_by_tamper",
  "denied_then_allowed",
  "revoked_then_used",
  "reaches",
  "touches_jewel",
  "exposed",
  "ember_touched",
  "corroborated_by",
  "workload_child",
  "fanout",
  "replicates",
  "agent_pace",
  "machine_pace",
  "broad_enumeration",
  "lockstep",
  "same_tooling",
  "overlapping_sessions",
  "same_origin_asn",
  "query",
] as const;

const DAY_MS = 86_400_000;
export const MemoryLineageKey = z.string().regex(/^(?:credential_lineage|session_lineage):[0-9a-f]{32}$/);
const UnitKey = z.union([MemoryLineageKey, z.string().regex(/^rule:V-[0-9]{3}[a-z]?\|[a-z_]{1,32}$/)]);
const StatementId = z.string().regex(/^s[0-9]{1,6}$/);
const Counter = z.strictObject({ kind: z.enum(MEMORY_COUNTER_KINDS) });
const Days = z.number().int().min(0).max(AGGREGATE_WINDOW_DAYS);

// The statements a verdict rests on, as code built them. A keeper disposition's subject is its keyed hash here.
export const MemoryStatement = z.discriminatedUnion("kind", [
  z.strictObject({
    id: StatementId,
    kind: z.literal("seen_before"),
    principal: KeyedHash,
    dimension: z.enum(MEMORY_SEEN_DIMENSIONS),
    status: z.enum(MEMORY_CLAIM_STATUSES),
    days: Days,
    of_days: Days,
    value: Tid,
  }),
  z.strictObject({
    id: StatementId,
    kind: z.literal("first_use"),
    principal: KeyedHash,
    dimension: z.enum(MEMORY_FIRST_USE_DIMENSIONS),
    confirmed: z.boolean(),
  }),
  z.strictObject({
    id: StatementId,
    kind: z.literal("not_from_outside"),
    principal: KeyedHash,
    confirmed: z.boolean(),
  }),
  z.strictObject({
    id: StatementId,
    kind: z.literal("deployer_iac"),
    principal: KeyedHash,
    stack_op_by_deploy_role: z.boolean(),
    stack_seen_before: z.boolean(),
  }),
  z.strictObject({
    id: StatementId,
    kind: z.literal("keeper_disposition"),
    rule_id: RuleId,
    subject: KeyedHash,
    signed: z.boolean(),
  }),
  z.strictObject({ id: StatementId, kind: z.literal("agent_claim") }),
]);

export const Fact = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("seen_before"), network_days: Days, fingerprint_days: Days, of_days: Days }),
  z.strictObject({ kind: z.literal("keeper_disposition") }),
  z.strictObject({ kind: z.literal("deployer_iac") }),
]);

export const MemoryVerdict = z.strictObject({
  unit_key: UnitKey,
  finding_set_sha256: Sha256Hex,
  call: z.enum(MEMORY_CALLS),
  because: z.array(StatementId).max(MEMORY_LIMITS.because),
  fact: Fact.nullable(),
  contested: z.boolean(),
  counter: z.array(Counter).max(MEMORY_LIMITS.counter),
  statements: z.array(MemoryStatement).max(MEMORY_LIMITS.statements),
});

export const CaseSummary = z.strictObject({
  case_id: Sha256Hex,
  actors: z.array(KeyedHash).max(MEMORY_LIMITS.case_actors),
  lineage_keys: z.array(MemoryLineageKey).max(MEMORY_LIMITS.case_keys),
  tooling: z.array(Sha256Hex).max(MEMORY_LIMITS.case_tooling),
  outcome: z.enum(MEMORY_CASE_STATUSES),
});

export const Refuted = z.strictObject({
  unit_key: UnitKey,
  rule_id: RuleId,
  subject_h: KeyedHash,
  counter: z.array(Counter).min(1).max(MEMORY_LIMITS.counter),
});

export const Disposition = z.strictObject({ rule_id: RuleId, subject_h: KeyedHash, decision_sha256: Sha256Hex });

export const Accused = z.strictObject({ lineage_key: MemoryLineageKey, since: IsoDate });
export type AccusedKey = z.infer<typeof Accused>;

export const CodeOnlyMark = z.strictObject({ id: Sha256Hex, since: IsoDate });
export type CodeOnlyMark = z.infer<typeof CodeOnlyMark>;

// The route proof's mark, keyed on the routed value's sha256. Its code is a closed list, so no text AWS chose is carried.
export const ROUTE_PROOF_OUTCOMES = ["held", "open", "not_provable", "not_read"] as const;
export const ROUTE_PROOF_CODES = [
  "AGENT_DENIED_ORG_POLICY",
  "AGENT_DENIED_IDENTITY",
  "AGENT_DENIED_UNNAMED",
  "AGENT_ROUTE_OPEN",
  "ThrottlingException",
  "ServiceUnavailableException",
  "ModelTimeoutException",
  "NoAnswer",
  "ValidationException",
  "ResourceNotFoundException",
  "ModelNotReadyException",
  "ModelErrorException",
  "InternalServerException",
  "OtherError",
  "NO_HUB_REGION_ROUTE",
  "HUB_ROUTE_ON_DEMAND",
  // A model answered the first proof of a value no earlier run read: the grant may still be taking effect.
  "GRANT_UNSETTLED",
] as const;
export type RouteProofCode = (typeof ROUTE_PROOF_CODES)[number];
export const RouteProofFoundationModel = z
  .string()
  .regex(/^arn:aws(-[a-z]+)*:bedrock:[a-z]{2}(-[a-z]+)+-[0-9]::foundation-model\/[A-Za-z0-9._:-]{1,128}$/);
export const RouteProofMark = z.strictObject({
  routed_sha256: Sha256Hex,
  outcome: z.enum(ROUTE_PROOF_OUTCOMES),
  code: z.enum(ROUTE_PROOF_CODES),
  arn: RouteProofFoundationModel.nullable(),
  run_id: RunId,
});
export type RouteProofMark = z.infer<typeof RouteProofMark>;

export const AgentMemory = z.strictObject({
  v: z.literal(1),
  run_id: RunId,
  day: IsoDate,
  verdicts: z.array(MemoryVerdict).max(MEMORY_LIMITS.verdicts),
  cases: z.array(CaseSummary).max(MEMORY_LIMITS.cases),
  refuted: z.array(Refuted).max(MEMORY_LIMITS.refuted),
  dispositions: z.array(Disposition).max(MEMORY_LIMITS.dispositions),
  accused: z.array(Accused).max(MEMORY_LIMITS.accused),
  // Optional: a memory written before the field existed still reads (and carries nothing).
  code_only: z.array(CodeOnlyMark).max(MEMORY_LIMITS.code_only).optional(),
  route_proof: RouteProofMark.optional(),
});
export type AgentMemory = z.infer<typeof AgentMemory>;

export type MemoryStatement = z.infer<typeof MemoryStatement>;
export type MemoryVerdict = z.infer<typeof MemoryVerdict>;

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** The accused keys carried forward: the earliest day each was accused, kept 400 days from it, sorted. */
export function carryAccused(prev: readonly AccusedKey[], fresh: readonly string[], day: string): AccusedKey[] {
  if (!IsoDate.safeParse(day).success) return [];
  const since = new Map<string, string>();
  const take = (k: string, d: string): void => {
    if (!MemoryLineageKey.safeParse(k).success || !IsoDate.safeParse(d).success) return;
    const held = since.get(k);
    if (held === undefined || d < held) since.set(k, d);
  };
  for (const a of prev) take(a.lineage_key, a.since);
  for (const k of fresh) take(k, day);
  const floor = new Date(Date.parse(`${day}T00:00:00Z`) - MEMORY_LIMITS.accused_days * DAY_MS)
    .toISOString()
    .slice(0, 10);
  return [...since]
    .filter(([, d]) => d >= floor)
    .sort(([ka, da], [kb, db]) => cmp(da, db) || cmp(ka, kb))
    .slice(-MEMORY_LIMITS.accused)
    .map(([lineage_key, d]) => ({ lineage_key, since: d }));
}

/** The code-only case ids carried forward: the earliest day each was kept code-only, kept 400 days from it, sorted. */
export function carryCodeOnly(prev: readonly CodeOnlyMark[], fresh: readonly string[], day: string): CodeOnlyMark[] {
  if (!IsoDate.safeParse(day).success) return [];
  const since = new Map<string, string>();
  const take = (id: string, d: string): void => {
    if (!Sha256Hex.safeParse(id).success || !IsoDate.safeParse(d).success) return;
    const held = since.get(id);
    if (held === undefined || d < held) since.set(id, d);
  };
  for (const m of prev) take(m.id, m.since);
  for (const id of fresh) take(id, day);
  const floor = new Date(Date.parse(`${day}T00:00:00Z`) - MEMORY_LIMITS.code_only_days * DAY_MS)
    .toISOString()
    .slice(0, 10);
  return [...since]
    .filter(([, d]) => d >= floor)
    .sort(([ia, da], [ib, db]) => cmp(da, db) || cmp(ia, ib))
    .slice(-MEMORY_LIMITS.code_only)
    .map(([id, d]) => ({ id, since: d }));
}

/** The object's bytes: RFC 8785 canonical JSON of the parsed memory. Throws on a memory outside the shape. */
export function encodeAgentMemory(m: AgentMemory): Uint8Array {
  const s = canonicalize(AgentMemory.parse(m));
  if (s === undefined) throw new TypeError("agent memory has no canonical JSON form");
  return new Uint8Array(Buffer.from(s, "utf8"));
}

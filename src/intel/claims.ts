import { z } from "zod";
import { EventFamily } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { EvidenceCitation } from "../model/finding.js";
import { AccountId, CredHandle, Eid, EventName, IsoDateTime, ResHandle, Tid, UserHandle } from "../model/primitives.js";
import { isVocab } from "../quarantine/vocab.js";
import { eventAhash } from "../rules/build.js";
import { checkAttempted } from "./check/attempted.js";
import { type CheckContext, rejected } from "./check/common.js";
import { checkFanout } from "./check/coord/fanout.js";
import { checkLockstep, LOCKSTEP } from "./check/coord/lockstep.js";
import { checkOverlappingSessions } from "./check/coord/overlapping_sessions.js";
import { checkAgentPace, checkBroadEnumeration, checkMachinePace } from "./check/coord/pace.js";
import { checkReplicates } from "./check/coord/replicates.js";
import { checkSameOriginAsn } from "./check/coord/same_origin_asn.js";
import { checkSameTooling } from "./check/coord/same_tooling.js";
import { checkDeniedThenAllowed } from "./check/denied_then_allowed.js";
import { checkDid } from "./check/did.js";
import { checkEscalates } from "./check/escalates.js";
import { checkFirstUse } from "./check/first_use.js";
import { checkFollowedByTamper } from "./check/followed_by_tamper.js";
import { checkFromOutside } from "./check/from_outside.js";
import { checkMinted } from "./check/minted.js";
import { checkNoPath } from "./check/no_path.js";
import { checkNotDeployer } from "./check/not_deployer.js";
import { checkNotSeen } from "./check/not_seen.js";
import { checkPrecedes } from "./check/precedes.js";
import { checkQuietInterval } from "./check/quiet_interval.js";
import { checkRevokedThenUsed } from "./check/revoked_then_used.js";
import { checkSameActor } from "./check/same_actor.js";
import { checkSameSource } from "./check/same_source.js";
import { checkSeenActive } from "./check/seen_active.js";
import { checkSessionOf } from "./check/session_of.js";
import { checkWorkloadChild } from "./check/workload_child.js";
import { HourBucketSchema } from "./fq/types.js";
import type { EvidenceStore } from "./store.js";

// Claims and checkers (event claims). A claim is a proposal; a statement is a claim a checker confirmed.

// How a check settled (OBSERVABILITY-FIT 1.4: the catalogue counts claims by it).
export const CLAIM_STATUSES = ["confirmed", "rejected", "undecidable"] as const;
export const ClaimStatus = z.enum(CLAIM_STATUSES);
export type ClaimStatus = z.infer<typeof ClaimStatus>;

// Why a check did not confirm. Closed; no reason ever carries a value from the claim or a record.
//   rejected:    CLAIM_SCHEMA, CLAIM_VOCAB, UNKNOWN_REF (the claim is malformed or names what the case does not hold),
//                NOT_FOUND (no such record, and the event reads vouch for the absence), MISMATCH (the records
//                contradict it), SOURCE_SHARED (one address, but a shared egress or cloud one, which proves nothing),
//                CITATION_INVALID (a confirmation the engine's citation check refused).
//   undecidable: REF_UNRESOLVED (the case names it, the store cannot resolve it), FIELD_ABSENT (a record lacks the
//                fact the check compares), NOT_COVERED (an event read in scope did not settle OK and drain),
//                OUTSIDE_WINDOW (the hour is not a complete hour inside the run's event window, or what the claim
//                looks for may lie before it), BASELINE_STARVED (fewer than the complete prior days the baseline
//                needs), BASELINE_ABSENT (this install keeps no counter or record for that dimension), BASELINE_MIXED
//                (the prior count also counts failed calls, so it neither proves nor refutes a successful one),
//                ORIGIN_AMBIGUOUS (more than one call could have started the stack, and they disagree).
export const CHECK_REASONS = [
  "CLAIM_SCHEMA",
  "CLAIM_VOCAB",
  "UNKNOWN_REF",
  "NOT_FOUND",
  "MISMATCH",
  "SOURCE_SHARED",
  "CITATION_INVALID",
  "REF_UNRESOLVED",
  "FIELD_ABSENT",
  "NOT_COVERED",
  "OUTSIDE_WINDOW",
  "BASELINE_STARVED",
  "BASELINE_ABSENT",
  "BASELINE_MIXED",
  "ORIGIN_AMBIGUOUS",
] as const;
export type CheckReason = (typeof CHECK_REASONS)[number];

// What a checker returns. `reason` is absent exactly on a confirmation.
export interface CheckResult {
  readonly status: ClaimStatus;
  readonly reason?: CheckReason;
  readonly cites: readonly EvidenceCitation[];
}

// The claim's own references.
const Actor = UserHandle;
const Target = z.union([ResHandle, Eid]);
const Credential = z.union([CredHandle, Tid]);
const Parent = z.union([UserHandle, Tid]);

export const DidClaim = z.strictObject({
  t: z.literal("did"),
  actor: Actor,
  action: EventName,
  target: Target.optional(),
  at: HourBucketSchema,
});
export const AttemptedClaim = z.strictObject({
  t: z.literal("attempted"),
  actor: Actor,
  action: EventName,
  at: HourBucketSchema,
});
export const MintedClaim = z.strictObject({ t: z.literal("minted"), parent: Parent, child: Credential });
export const SessionOfClaim = z.strictObject({ t: z.literal("session_of"), assume: Tid, use: Tid });
// No `source_tuple` variant: a shared NAT and a caller-chosen user agent prove nothing about who (closes O13, S8).
export const SameActorClaim = z.strictObject({
  t: z.literal("same_actor"),
  a: Tid,
  b: Tid,
  via: z.enum(["credential", "session"]),
});
export const SameSourceClaim = z.strictObject({ t: z.literal("same_source"), a: Tid, b: Tid });
export const PRECEDES_MAX_MINUTES = 1440;
export const PrecedesClaim = z.strictObject({
  t: z.literal("precedes"),
  a: Tid,
  b: Tid,
  within_minutes: z.number().int().min(1).max(PRECEDES_MAX_MINUTES),
});

// behaviour and origin claims. A principal is a user- handle or the principal of a held event. A first-use value is the
// event that shows it (a Tid) or a short code-like word the checker reads per dimension; a word is matched against a
// closed format, never echoed.
export const FIRST_USE_DIMENSIONS = ["network", "service", "region", "hour_of_week", "ua_class", "tier"] as const;
export const FIRST_USE_WORD = /^[A-Za-z0-9._-]{1,128}$/;
const Principal = z.union([UserHandle, Tid]);
export const FirstUseClaim = z.strictObject({
  t: z.literal("first_use"),
  principal: Principal,
  dimension: z.enum(FIRST_USE_DIMENSIONS),
  value: z.union([Tid, z.string().regex(FIRST_USE_WORD)]),
});
export const FromOutsideClaim = z.strictObject({ t: z.literal("from_outside"), tid: Tid });
export const NotDeployerClaim = z.strictObject({ t: z.literal("not_deployer"), tid: Tid });
export const EscalatesClaim = z.strictObject({ t: z.literal("escalates"), principal: Principal, via: Tid });
export const FollowedByTamperClaim = z.strictObject({
  t: z.literal("followed_by_tamper"),
  anchor: Tid,
  within_minutes: z.number().int().min(1).max(PRECEDES_MAX_MINUTES),
});
export const DeniedThenAllowedClaim = z.strictObject({
  t: z.literal("denied_then_allowed"),
  principal: Principal,
  family: EventFamily,
});
export const RevokedThenUsedClaim = z.strictObject({ t: z.literal("revoked_then_used"), principal: Principal });

// the lineage claims.
export const WorkloadChildClaim = z.strictObject({ t: z.literal("workload_child"), creator: Principal, workload: Tid });
export const LineageWindow = z.strictObject({ from: HourBucketSchema, to: HourBucketSchema });
export const FanoutClaim = z.strictObject({ t: z.literal("fanout"), origin: Principal, window: LineageWindow });
export const ReplicatesClaim = z.strictObject({ t: z.literal("replicates"), root: Principal });

// (A1.8): the pace of one actor, and lockstep, a coordination claim whose members are only ever `linked`.
export const AgentPaceClaim = z.strictObject({ t: z.literal("agent_pace"), actor: Principal });
export const MachinePaceClaim = z.strictObject({ t: z.literal("machine_pace"), actor: Principal });
export const BroadEnumerationClaim = z.strictObject({ t: z.literal("broad_enumeration"), actor: Principal });
export const LockstepClaim = z.strictObject({
  t: z.literal("lockstep"),
  set: z.array(Principal).min(LOCKSTEP.actors_min).max(LOCKSTEP.actors_max),
});
// (A1.8): the pairwise coordination claims, each only ever `linked`.
export const SameToolingClaim = z.strictObject({ t: z.literal("same_tooling"), a: Principal, b: Principal });
export const OverlappingSessionsClaim = z.strictObject({
  t: z.literal("overlapping_sessions"),
  a: Principal,
  b: Principal,
});
export const SameOriginAsnClaim = z.strictObject({ t: z.literal("same_origin_asn"), a: Principal, b: Principal });

export const Claim = z.discriminatedUnion("t", [
  DidClaim,
  AttemptedClaim,
  MintedClaim,
  SessionOfClaim,
  SameActorClaim,
  SameSourceClaim,
  PrecedesClaim,
  FirstUseClaim,
  FromOutsideClaim,
  NotDeployerClaim,
  EscalatesClaim,
  FollowedByTamperClaim,
  DeniedThenAllowedClaim,
  RevokedThenUsedClaim,
  WorkloadChildClaim,
  FanoutClaim,
  ReplicatesClaim,
  AgentPaceClaim,
  MachinePaceClaim,
  BroadEnumerationClaim,
  LockstepClaim,
  SameToolingClaim,
  OverlappingSessionsClaim,
  SameOriginAsnClaim,
]);
export type Claim = z.infer<typeof Claim>;
export type ClaimType = Claim["t"];
export type ClaimOf<T extends ClaimType> = Extract<Claim, { t: T }>;

// The event claims and the behaviour and origin claims, each group in its own order.
export const EVENT_CLAIM_TYPES: readonly ClaimType[] = Object.freeze([
  "did",
  "attempted",
  "minted",
  "session_of",
  "same_actor",
  "same_source",
  "precedes",
]);
export const BEHAVIOUR_CLAIM_TYPES: readonly ClaimType[] = Object.freeze([
  "first_use",
  "from_outside",
  "not_deployer",
  "escalates",
  "followed_by_tamper",
  "denied_then_allowed",
  "revoked_then_used",
]);
// The lineage claims: what they confirm joins an actor as `lineage`.
export const LINEAGE_CLAIM_TYPES: readonly ClaimType[] = Object.freeze(["workload_child", "fanout", "replicates"]);
// The pace and coordination claims. What a coordination claim joins is only ever `linked`.
export const COORDINATION_CLAIM_TYPES: readonly ClaimType[] = Object.freeze([
  "agent_pace",
  "machine_pace",
  "broad_enumeration",
  "lockstep",
  "same_tooling",
  "overlapping_sessions",
  "same_origin_asn",
]);
export const CLAIM_TYPES: readonly ClaimType[] = Object.freeze([
  ...EVENT_CLAIM_TYPES,
  ...BEHAVIOUR_CLAIM_TYPES,
  ...LINEAGE_CLAIM_TYPES,
  ...COORDINATION_CLAIM_TYPES,
]);

// The four code-only claims: activity and absence. Code makes them, a model never can: they are a union of their own,
// outside `Claim`, so `checkClaim` (what a proposal reaches) refuses them as CLAIM_SCHEMA and only `checkCodeClaim`
// decides them.
const Subject = z.union([CredHandle, Tid]);
export const SeenActiveClaim = z.strictObject({ t: z.literal("seen_active"), subject: Subject });
export const QuietIntervalClaim = z.strictObject({
  t: z.literal("quiet_interval"),
  subject: Subject,
  from: IsoDateTime,
  to: IsoDateTime,
});
export const NotSeenClaim = z.strictObject({
  t: z.literal("not_seen"),
  actor: z.union([UserHandle, Tid]),
  family: EventFamily,
  scope: AccountId,
});
export const NoPathClaim = z.strictObject({ t: z.literal("no_path"), from: z.union([UserHandle, Tid]), jewel: Target });

export const CodeClaim = z.discriminatedUnion("t", [SeenActiveClaim, QuietIntervalClaim, NotSeenClaim, NoPathClaim]);
export type CodeClaim = z.infer<typeof CodeClaim>;
export type CodeClaimType = CodeClaim["t"];
export type CodeClaimOf<T extends CodeClaimType> = Extract<CodeClaim, { t: T }>;
export const CODE_CLAIM_TYPES: readonly CodeClaimType[] = Object.freeze([
  "seen_active",
  "quiet_interval",
  "not_seen",
  "no_path",
]);

// Claim types whose statements never feed a pattern: one address says nothing about who.
export const PATTERN_INELIGIBLE: ReadonlySet<ClaimType> = new Set<ClaimType>([
  "same_source",
  "lockstep",
  "same_tooling",
  "overlapping_sessions",
  "same_origin_asn",
]);

// Every reference a claim carries, in field order.
export function claimRefs(c: Claim): readonly string[] {
  switch (c.t) {
    case "did":
      return c.target === undefined ? [c.actor] : [c.actor, c.target];
    case "attempted":
      return [c.actor];
    case "minted":
      return [c.parent, c.child];
    case "session_of":
      return [c.assume, c.use];
    case "same_actor":
    case "same_source":
    case "precedes":
      return [c.a, c.b];
    case "first_use":
      return c.value.startsWith("t/") ? [c.principal, c.value] : [c.principal];
    case "from_outside":
    case "not_deployer":
      return [c.tid];
    case "escalates":
      return [c.principal, c.via];
    case "followed_by_tamper":
      return [c.anchor];
    case "denied_then_allowed":
    case "revoked_then_used":
      return [c.principal];
    case "workload_child":
      return [c.creator, c.workload];
    case "fanout":
      return [c.origin];
    case "replicates":
      return [c.root];
    case "agent_pace":
    case "machine_pace":
    case "broad_enumeration":
      return [c.actor];
    case "lockstep":
      return [...c.set];
    case "same_tooling":
    case "overlapping_sessions":
    case "same_origin_asn":
      return [c.a, c.b];
  }
}

function dispatch(c: Claim, store: EvidenceStore): CheckResult {
  switch (c.t) {
    case "did":
      return checkDid(c, store);
    case "attempted":
      return checkAttempted(c, store);
    case "minted":
      return checkMinted(c, store);
    case "session_of":
      return checkSessionOf(c, store);
    case "same_actor":
      return checkSameActor(c, store);
    case "same_source":
      return checkSameSource(c, store);
    case "precedes":
      return checkPrecedes(c, store);
    case "first_use":
      return checkFirstUse(c, store);
    case "from_outside":
      return checkFromOutside(c, store);
    case "not_deployer":
      return checkNotDeployer(c, store);
    case "escalates":
      return checkEscalates(c, store);
    case "followed_by_tamper":
      return checkFollowedByTamper(c, store);
    case "denied_then_allowed":
      return checkDeniedThenAllowed(c, store);
    case "revoked_then_used":
      return checkRevokedThenUsed(c, store);
    case "workload_child":
      return checkWorkloadChild(c, store);
    case "fanout":
      return checkFanout(c, store);
    case "replicates":
      return checkReplicates(c, store);
    case "agent_pace":
      return checkAgentPace(c, store);
    case "machine_pace":
      return checkMachinePace(c, store);
    case "broad_enumeration":
      return checkBroadEnumeration(c, store);
    case "lockstep":
      return checkLockstep(c, store);
    case "same_tooling":
      return checkSameTooling(c, store);
    case "overlapping_sessions":
      return checkOverlappingSessions(c, store);
    case "same_origin_asn":
      return checkSameOriginAsn(c, store);
  }
}

// A dotted path through plain objects; own properties only, so a path never reads a prototype (rules/invariants.ts).
function fieldAt(record: unknown, path: string): unknown {
  let at: unknown = record;
  for (const step of path.split(".")) {
    if (at === null || typeof at !== "object" || Array.isArray(at) || !Object.hasOwn(at, step)) return undefined;
    at = (at as Record<string, unknown>)[step];
  }
  return at;
}

function citationValid(c: EvidenceCitation, store: EvidenceStore): boolean {
  let record: unknown;
  if (c.ref.startsWith("e/")) {
    const r: EvidenceRecord | undefined = store.evidence.get(c.ref as Eid);
    if (r === undefined || r.ahash !== c.ahash_at_eval) return false;
    record = r;
  } else {
    const e = store.events.get(c.ref as Tid);
    if (e === undefined || eventAhash(e) !== c.ahash_at_eval) return false;
    record = e;
  }
  return c.fields.length > 0 && c.fields.every((f) => fieldAt(record, f) !== undefined);
}

/**
 * The engine's citation check over a checker's result: every cite names a record this run holds, at the hash the
 * engine computes for it, and every field it names is on that record; a confirmation cites at least one.
 */
export function revalidate(r: CheckResult, store: EvidenceStore): { result: CheckResult; defect: boolean } {
  if (r.status !== "confirmed") return { result: r, defect: false };
  if (r.cites.length > 0 && r.cites.every((c) => citationValid(c, store))) return { result: r, defect: false };
  return { result: { status: "rejected", reason: "CITATION_INVALID", cites: [] }, defect: true };
}

export interface CheckOutcome extends CheckResult {
  // The claim's type, when it parsed.
  readonly type?: ClaimType | CodeClaimType;
  // A checker confirmed with a citation the engine refused: the caller raises CHECKER_DEFECT (high).
  readonly defect: boolean;
}

/**
 * Checks one proposed claim against the run's store: the schema, the vocabulary, the case closure, then the type's
 * checker, then the engine's citation check.
 */
export function checkClaim(input: unknown, ctx: CheckContext, store: EvidenceStore): CheckOutcome {
  const parsed = Claim.safeParse(input);
  if (!parsed.success) return { ...rejected("CLAIM_SCHEMA"), defect: false };
  const claim = parsed.data;
  const type = claim.t;
  if ((claim.t === "did" || claim.t === "attempted") && !isVocab("event_name", claim.action)) {
    return { type, ...rejected("CLAIM_VOCAB"), defect: false };
  }
  const closure = new Set(ctx.closure);
  if (!claimRefs(claim).every((r) => closure.has(r))) return { type, ...rejected("UNKNOWN_REF"), defect: false };
  const { result, defect } = revalidate(dispatch(claim, store), store);
  return { type, ...result, defect };
}

export function codeClaimRefs(c: CodeClaim): readonly string[] {
  switch (c.t) {
    case "seen_active":
    case "quiet_interval":
      return [c.subject];
    case "not_seen":
      return [c.actor];
    case "no_path":
      return [c.from, c.jewel];
  }
}

function dispatchCode(c: CodeClaim, store: EvidenceStore): CheckResult {
  switch (c.t) {
    case "seen_active":
      return checkSeenActive(c, store);
    case "quiet_interval":
      return checkQuietInterval(c, store);
    case "not_seen":
      return checkNotSeen(c, store);
    case "no_path":
      return checkNoPath(c, store);
  }
}

/**
 * Checks one code-made activity or absence claim: the schema, the case closure (an activity subject must be of the case
 * lineage), the type's checker, then the engine's citation check, exactly as `checkClaim`. Never reached by a proposal:
 * `checkClaim` refuses these types.
 */
export function checkCodeClaim(input: unknown, ctx: CheckContext, store: EvidenceStore): CheckOutcome {
  const parsed = CodeClaim.safeParse(input);
  if (!parsed.success) return { ...rejected("CLAIM_SCHEMA"), defect: false };
  const claim = parsed.data;
  const type = claim.t;
  const closure = new Set(ctx.closure);
  if (!codeClaimRefs(claim).every((r) => closure.has(r))) return { type, ...rejected("UNKNOWN_REF"), defect: false };
  const { result, defect } = revalidate(dispatchCode(claim, store), store);
  return { type, ...result, defect };
}

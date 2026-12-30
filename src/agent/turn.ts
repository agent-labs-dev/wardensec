import { z } from "zod";
import { HourBucketSchema, Query, Ref } from "../intel/fq/types.js";
import { EventFamily } from "../model/event.js";
import { VendorRuleId } from "../model/finding.js";
import { FindingId, Tid } from "../model/primitives.js";
import { RuleDraftStructure } from "../model/rule-draft.js";
import { checkTurn } from "./turn-check.js";

// The agent's turn: the only shape a model's reply may take.

export const AGENT_JOBS = ["triage", "investigate", "hunt", "harden", "chat"] as const;
export const AgentJob = z.enum(AGENT_JOBS);
export type AgentJob = z.infer<typeof AgentJob>;

// The caps a turn is held to (A1.4, A1.6, A1.10).
export const TURN_LIMITS = Object.freeze({
  queries: 6,
  reads: 4,
  claims: 8,
  verdicts: 8,
  proposals: 4,
  narrative: 10,
  // A slot sentence: at most 220 characters, citing 1 to 4 statements (A1.10).
  sentence_chars: 220,
  sentence_cites_min: 1,
  sentence_cites_max: 4,
  // Statements a verdict or a proposal rests on.
  because_max: 8,
  // A proposal's "why", in slot sentences.
  why_max: 3,
  // A follow-up read by names: event names; iam.simulate: actions and resources (A1.4).
  read_names_max: 8,
  simulate_actions_max: 40,
  simulate_resources_max: 10,
  // lockstep names a set of actors: at least 3 (A1.8).
  lockstep_min: 3,
  lockstep_max: 16,
  // precedes and followed_by_tamper look at most a day ahead (INT 3.11).
  within_minutes_max: 1440,
  // A suppression proposal expires within 30 days (A1.6).
  expires_days_max: 30,
  // posture.fix names the findings it closes.
  fix_findings_max: 16,
});

// A word the model may name (an event name, a region, an action, a fix template, a setting): a short code-like token.
export const TURN_WORD = /^[A-Za-z0-9._-]{1,128}$/;
const Word = z.string().regex(TURN_WORD);
// An IAM action an iam.simulate read names (`service:Action`): the one word with a colon.
export const IAM_ACTION_WORD = /^[a-z0-9-]{1,64}:[A-Za-z0-9]{1,128}$/;
const IamAction = z.string().regex(IAM_ACTION_WORD);
// A statement the model may cite, as the payload numbers them (s1, s2, ...); a triage unit, as the payload numbers them.
export const STATEMENT_ID = /^s[0-9]{1,6}$/;
export const UNIT_ID = /^u[0-9]{1,6}$/;
export const StatementId = z.string().regex(STATEMENT_ID);
export const UnitId = z.string().regex(UNIT_ID);

const Minutes = z.number().int().min(1).max(TURN_LIMITS.within_minutes_max);
const Pair = { a: Tid, b: Tid };
const RefPair = { a: Ref, b: Ref };

// A follow-up read's window: two hours, both named. Its length is the follow-up validator's.
export const ReadWindow = z.strictObject({ from: HourBucketSchema, to: HourBucketSchema });

// The claims a model may propose (INT 3.11 minus its four code-only types, plus A1.8's lineage and coordination claims).
export const PlannerClaim = z.discriminatedUnion("t", [
  z.strictObject({ t: z.literal("did"), actor: Ref, action: Word, target: Ref.optional(), at: HourBucketSchema }),
  z.strictObject({ t: z.literal("attempted"), actor: Ref, action: Word, at: HourBucketSchema }),
  z.strictObject({ t: z.literal("minted"), parent: Ref, child: Ref }),
  z.strictObject({ t: z.literal("session_of"), assume: Tid, use: Tid }),
  z.strictObject({ t: z.literal("same_actor"), ...Pair, via: z.enum(["credential", "session"]) }),
  z.strictObject({ t: z.literal("same_source"), ...Pair }),
  z.strictObject({ t: z.literal("precedes"), ...Pair, within_minutes: Minutes }),
  z.strictObject({
    t: z.literal("first_use"),
    principal: Ref,
    dimension: z.enum(["network", "service", "region", "hour_of_week", "ua_class", "tier"]),
    value: z.union([Ref, Word]),
  }),
  z.strictObject({ t: z.literal("from_outside"), tid: Tid }),
  z.strictObject({ t: z.literal("not_deployer"), tid: Tid }),
  z.strictObject({ t: z.literal("escalates"), principal: Ref, via: Tid }),
  z.strictObject({ t: z.literal("followed_by_tamper"), anchor: Tid, within_minutes: Minutes }),
  z.strictObject({ t: z.literal("denied_then_allowed"), principal: Ref, family: EventFamily }),
  z.strictObject({ t: z.literal("revoked_then_used"), principal: Ref }),
  z.strictObject({ t: z.literal("reaches"), from: Ref, jewel: Ref }),
  z.strictObject({ t: z.literal("touches_jewel"), tid: Tid }),
  z.strictObject({ t: z.literal("exposed"), resource: Ref, how: z.enum(["internet", "external_principal"]) }),
  z.strictObject({ t: z.literal("ember_touched"), tid: Tid }),
  z.strictObject({
    t: z.literal("corroborated_by"),
    finding: FindingId,
    source: z.enum(["guardduty", "access_analyzer", "inspector"]),
  }),
  // A1.8: lineage claims.
  z.strictObject({ t: z.literal("workload_child"), creator: Ref, workload: Ref }),
  z.strictObject({ t: z.literal("fanout"), origin: Ref, window: ReadWindow }),
  z.strictObject({ t: z.literal("replicates"), root: Ref }),
  // A1.8: behaviour of one actor.
  z.strictObject({ t: z.literal("agent_pace"), actor: Ref }),
  z.strictObject({ t: z.literal("machine_pace"), actor: Ref }),
  z.strictObject({ t: z.literal("broad_enumeration"), actor: Ref }),
  // A1.8: coordination claims (linked only).
  z.strictObject({
    t: z.literal("lockstep"),
    set: z.array(Ref).min(TURN_LIMITS.lockstep_min).max(TURN_LIMITS.lockstep_max),
  }),
  z.strictObject({ t: z.literal("same_tooling"), ...RefPair }),
  z.strictObject({ t: z.literal("overlapping_sessions"), ...RefPair }),
  z.strictObject({ t: z.literal("same_origin_asn"), ...RefPair }),
]);
export type PlannerClaim = z.infer<typeof PlannerClaim>;
export type PlannerClaimType = PlannerClaim["t"];

// INT 3.11's absence claims: code makes them, a model never can. They are not in the union above.
export const CODE_ONLY_CLAIMS = ["seen_active", "quiet_interval", "not_seen", "no_path"] as const;

// The closed list of follow-up reads (A1.4). Parameters are handles only; code resolves them.
export const FollowUpRead = z.discriminatedUnion("read", [
  z.strictObject({ read: z.literal("trail.by_credential"), credential: Ref, window: ReadWindow }),
  z.strictObject({ read: z.literal("trail.by_principal"), principal: Ref, window: ReadWindow }),
  z.strictObject({
    read: z.literal("trail.by_names"),
    names: z.array(Word).min(1).max(TURN_LIMITS.read_names_max),
    window: ReadWindow,
    region: Word.optional(),
  }),
  z.strictObject({ read: z.literal("eksaudit.by_identity"), cluster: Ref, identity: Ref, window: ReadWindow }),
  z.strictObject({ read: z.literal("flow.by_eni"), network: Ref, window: ReadWindow }),
  z.strictObject({ read: z.literal("flow.by_addr"), network: Ref, window: ReadWindow }),
  z.strictObject({ read: z.literal("iam.entity"), subject: Ref }),
  z.strictObject({
    read: z.literal("iam.simulate"),
    principal: Ref,
    actions: z.array(IamAction).min(1).max(TURN_LIMITS.simulate_actions_max),
    resources: z.array(Ref).max(TURN_LIMITS.simulate_resources_max),
  }),
]);
export type FollowUpRead = z.infer<typeof FollowUpRead>;
export type FollowUpReadKind = FollowUpRead["read"];

// A1.10: a sentence with slots; the narrative gate holds its characters, words and slots.
export const SlotSentence = z.strictObject({
  text: z
    .string()
    .min(1)
    .max(TURN_LIMITS.sentence_chars)
    .describe(
      "One sentence. Identifiers in braces, {user-3}; numbers only as {n:s2.within_minutes}; no other digits. Each must come from a cited statement.",
    ),
  cites: z.array(StatementId).min(TURN_LIMITS.sentence_cites_min).max(TURN_LIMITS.sentence_cites_max),
});
export type SlotSentence = z.infer<typeof SlotSentence>;

// A1.6: what TRIAGE may say about one unit. Link claims for part_of_case and escalate go in `claims`.
export const TriageCall = z.strictObject({
  unit: UnitId,
  call: z.enum(["matches_history", "needs_look", "part_of_case", "escalate"]),
  because: z.array(StatementId).max(TURN_LIMITS.because_max),
});
export type TriageCall = z.infer<typeof TriageCall>;

const Because = z.array(StatementId).min(1).max(TURN_LIMITS.because_max);
const Why = z.array(SlotSentence).max(TURN_LIMITS.why_max).optional();

// A1.6 and A1.9: an unsigned proposal. Nothing is muted, tightened or added until a keeper signs it.
export const ProposalDraft = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("suppression"),
    rule: VendorRuleId,
    subject: Ref,
    expires_days: z.number().int().min(1).max(TURN_LIMITS.expires_days_max),
    because: Because,
    why: Why,
  }),
  z.strictObject({
    kind: z.literal("rule.tighten"),
    rule: VendorRuleId,
    setting: Word,
    value: z.number(),
    because: Because,
    why: Why,
  }),
  z.strictObject({ kind: z.literal("rule.instance"), rule: VendorRuleId, subject: Ref, because: Because, why: Why }),
  // A draft customer rule, typed structure only; no `why`, since a sentence is the keeper's to write.
  RuleDraftStructure.extend({ kind: z.literal("rule.draft"), because: Because }),
  z.strictObject({
    kind: z.literal("posture.fix"),
    template: Word,
    findings: z.array(FindingId).min(1).max(TURN_LIMITS.fix_findings_max),
    because: Because,
    why: Why,
  }),
]);
export type ProposalDraft = z.infer<typeof ProposalDraft>;
export type ProposalKind = ProposalDraft["kind"];

const base = {
  queries: z.array(Query).max(TURN_LIMITS.queries),
  reads: z.array(FollowUpRead).max(TURN_LIMITS.reads),
  claims: z.array(PlannerClaim).max(TURN_LIMITS.claims),
  done: z.boolean(),
};
const verdicts = z.array(TriageCall).max(TURN_LIMITS.verdicts).optional();
const proposals = z.array(ProposalDraft).max(TURN_LIMITS.proposals).optional();
const narrative = z.array(SlotSentence).max(TURN_LIMITS.narrative).optional();

// One strict schema per job. Its JSON Schema is what the Bedrock call's `turn` tool carries (A1.3).
export const TURN_SCHEMAS = Object.freeze({
  triage: z.strictObject({ ...base, verdicts, proposals }),
  investigate: z.strictObject({ ...base, narrative }),
  hunt: z.strictObject(base),
  harden: z.strictObject({ ...base, proposals }),
  // the chat answers in slot sentences like INVESTIGATE; it proposes and gives verdicts on nothing.
  chat: z.strictObject({ ...base, narrative }),
});

export interface AgentTurn {
  readonly queries: readonly Query[];
  readonly reads: readonly FollowUpRead[];
  readonly claims: readonly PlannerClaim[];
  readonly verdicts?: readonly TriageCall[];
  readonly proposals?: readonly ProposalDraft[];
  readonly narrative?: readonly SlotSentence[];
  readonly done: boolean;
}

/** The strict schema alone: true when zod accepts the value as the job's turn. */
export function schemaAccepts(job: AgentJob, value: unknown): boolean {
  return TURN_SCHEMAS[job].safeParse(value).success;
}

// Why a turn was not admitted, by closed code: the schema refused it (and the twin agreed), or the two disagreed.
export type TurnRefusal = "TURN_SCHEMA" | "TURN_TWIN_DISAGREE";
export type TurnAdmission =
  | { readonly ok: true; readonly turn: AgentTurn }
  | { readonly ok: false; readonly code: TurnRefusal };

/**
 * Gates and G1b of A1.4: the job's strict schema, then agreement with the hand-written twin. A turn either schema or
 * twin refuses is dropped; when only one of them refuses, the drop is a disagreement, counted on its own.
 */
export function admitTurn(job: AgentJob, value: unknown): TurnAdmission {
  const parsed = TURN_SCHEMAS[job].safeParse(value);
  const twin = checkTurn(job, value).ok;
  if (parsed.success !== twin) return { ok: false, code: "TURN_TWIN_DISAGREE" };
  if (!parsed.success) return { ok: false, code: "TURN_SCHEMA" };
  return { ok: true, turn: parsed.data as AgentTurn };
}

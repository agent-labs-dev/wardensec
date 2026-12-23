import { z } from "zod";
import { AgentMemory, MemoryLineageKey } from "./agent-memory.js";
import { EventRecord } from "./event.js";
import { EvidenceRecord } from "./evidence.js";
import { AgentsBlock, CANARY_HITS_MAX, CanaryHitKind } from "./ledger.js";
import { FindingId, IsoDateTime, KeyedHash, RunId, Sha256Hex, Tid } from "./primitives.js";
import { RuleDraftStructure } from "./rule-draft.js";

// What a run's agents step leaves.

export const AGENTS_RESULT_SELF_CODES = [
  "AGENT_STEP_SKIPPED",
  "AGENT_BUDGET_REACHED",
  "AGENT_CANARY_HIT",
  "AGENT_REFUTER_UNAVAILABLE",
  "AGENT_TRIAGE_DEFERRED",
  "CHECKER_DEFECT",
  // the step found the agents tripped (src/llm/trip.ts) and called no model.
  "LLM_TRIPPED",
  "AGENT_ROUTE_OPEN",
  // the hub stack grants the agents no model (AgentModelArns empty): agents off, no trip read, no model call.
  "AGENT_NO_MODEL_GRANTED",
] as const;
export const AgentsResultSelfCode = z.enum(AGENTS_RESULT_SELF_CODES);

// AGENT_NO_MODEL_GRANTED in words, the same on Health, the Agents page, the agents' settings and the run page.
// The same head and sentence the console's agents state gives (src/console/model/live-state.ts): the policy allows the
// agents, and AWS has granted them no model to call.
export const NO_MODEL_GRANTED_WORDS = Object.freeze({
  head: "AI agents: allowed, no model access",
  why: "The latest scan found no AI model that Warden is allowed to call, so Warden's fixed rules decide every finding and case.",
  how: "Check Bedrock access under Settings, Agents to see which model is missing.",
});

// The closed class of a Bedrock AccessDenied, by the policy type AWS's message named (src/awslite/svc/bedrock-runtime.ts
// AGENT_DENIED_CODES holds the same words).
export const AGENT_DENIED_RECORD_CODES = [
  "AGENT_DENIED_ORG_POLICY",
  "AGENT_DENIED_IDENTITY",
  "AGENT_DENIED_UNNAMED",
] as const;
export const AgentDeniedRecord = z.strictObject({
  role: z.enum(["lead", "triage", "hunt", "refuter"]),
  code: z.enum(AGENT_DENIED_RECORD_CODES),
});
export type AgentDeniedRecord = z.infer<typeof AgentDeniedRecord>;
export type AgentsResultSelfCode = z.infer<typeof AgentsResultSelfCode>;

export const NARRATIVE_CASES_MAX = 12;
export const NARRATIVE_SENTENCES_MAX = 12;

const StatementRef = z.string().regex(/^s[0-9]{1,6}$/);

export const NarrativeRender = z.strictObject({
  case_id: Sha256Hex,
  // The slot form as the gates passed it; the surface fences every reference (A1.10).
  sentences: z
    .array(z.strictObject({ text: z.string().min(1).max(400), cites: z.array(StatementRef).min(1).max(8) }))
    .max(NARRATIVE_SENTENCES_MAX),
});
export type NarrativeRender = z.infer<typeof NarrativeRender>;

// HUNT's lead kinds, closed; src/intel/leads.ts decides which.
export const LEAD_KINDS = [
  "credential_misuse",
  "enumeration",
  "persistence",
  "privilege_escalation",
  "exfil_staging",
  "defense_evasion",
  "swarm",
  "replication",
  "lateral_movement",
] as const;
export const LeadKind = z.enum(LEAD_KINDS);
export const LEADS_KEPT_MAX = 30;

// A lead past the bar, as the next run reads it to seed a `hunt` case: stable ids only, never a run's handle.
export const LeadRecord = z.strictObject({
  key: Sha256Hex,
  kind: LeadKind,
  lineage_keys: z.array(MemoryLineageKey).max(64),
  principals: z.array(KeyedHash).max(16),
  refs: z.array(Tid).min(1).max(16),
  claim_kinds: z.array(z.string().regex(/^[a-z_]{1,32}$/)).max(32),
  statements: z.number().int().min(2).max(1000),
  linked: z.array(Sha256Hex).max(64),
  last_at: IsoDateTime,
});
export type LeadRecord = z.infer<typeof LeadRecord>;

// HARDEN's rows, ranked by code; a keeper signs one through decide, nothing applies it here.
export const HARDEN_KINDS = ["posture.fix", "rule.tighten", "rule.instance", "suppression", "rule.draft"] as const;
export const HARDEN_ROWS_KEPT_MAX = 32;
// the typed fields of a vulnerability fix (src/agent/harden/fix-templates/vulns.ts VulnFixSpec), filled by code from
// the unit's matches and the advisories' own fix sources, never by a model. The renderer holds each field to its
// grammar again; a spec it refuses renders nothing.
const Token = (re: RegExp) => z.string().regex(re);
export const VulnFixRecord = z.discriminatedUnion("template", [
  z.strictObject({
    template: z.literal("vuln_upgrade_package"),
    ecosystem: Token(/^[a-z]{2,10}$/),
    name: z.string().min(1).max(256),
    to: z.strictObject({ ecosystem: Token(/^[a-z]{2,10}$/), version: Token(/^[A-Za-z0-9._+~:-]{1,128}$/) }),
  }),
  z.strictObject({
    template: z.literal("vuln_managed_upgrade"),
    service: z.enum(["rds", "elasticache", "opensearch", "eks", "msk", "mq"]),
    resource: Token(/^[A-Za-z][A-Za-z0-9-]{0,62}$/),
    to_version: Token(/^[0-9]{1,3}(?:\.[0-9]{1,3}){0,3}$/),
  }),
]);
export type VulnFixRecord = z.infer<typeof VulnFixRecord>;

/** one Fix-now unit's code-run check (agent/jobs/vulns.ts checkedSentence), by the unit's card id. */
export const VulnCheckRecord = z.strictObject({
  unit: Token(/^[0-9a-f]{8}$/),
  sentence: z.string().min(1).max(200),
});
export type VulnCheckRecord = z.infer<typeof VulnCheckRecord>;

export const HardenRecord = z.strictObject({
  id: Sha256Hex,
  kind: z.enum(HARDEN_KINDS),
  provenance: z.literal("model"),
  findings: z.array(FindingId).max(64),
  rank: z.strictObject({
    jewels: z.number().int().min(0),
    internet: z.boolean(),
    external_principal: z.boolean(),
    exploit: z.boolean(),
    oldest: z.union([z.literal(""), IsoDateTime]),
  }),
  template: z
    .string()
    .regex(/^[a-z0-9_]{1,64}$/)
    .optional(),
  setting: z
    .string()
    .regex(/^[a-z0-9_.]{1,64}$/)
    .optional(),
  value: z.number().finite().optional(),
  replay_count: z.number().int().min(0).optional(),
  rule: z
    .string()
    .regex(/^V-[0-9]{3}[a-z]?$/)
    .optional(),
  subject_h: KeyedHash.optional(),
  expires_days: z.number().int().min(1).max(30).optional(),
  contested: z.boolean().optional(),
  // a draft customer rule's typed structure (src/model/rule-draft.ts); nothing a model wrote but closed words.
  rule_draft: RuleDraftStructure.optional(),
  // the closed kinds of the counter-facts code confirmed against a suppression (a claim type, or `query`).
  counter: z
    .array(z.string().regex(/^[a-z_]{1,32}$/))
    .max(4)
    .optional(),
  // a row naming a vulnerability template carries the typed fix code built for it.
  vuln_fix: VulnFixRecord.optional(),
});
export type HardenRecord = z.infer<typeof HardenRecord>;

export const AgentsResult = z.strictObject({
  v: z.literal(1),
  run_id: RunId,
  block: AgentsBlock,
  // The run's model dollars at list price and the follow-up gigabytes its reads scanned.
  spend: z.strictObject({
    usd: z.number().min(0),
    gb: z.number().min(0),
    custom_usd: z.number().min(0).optional(),
    vuln_usd: z.number().min(0).optional(),
  }),
  canary_hits: z.array(z.strictObject({ subject: z.literal("agents"), kind: CanaryHitKind })).max(CANARY_HITS_MAX),
  self_codes: z.array(AgentsResultSelfCode).max(AGENTS_RESULT_SELF_CODES.length),
  memory: AgentMemory.nullable(),
  narratives: z.array(NarrativeRender).max(NARRATIVE_CASES_MAX),
  // Cases whose plan request a confirmed agent statement extended (written under proposals/defend/).
  plans_extended: z.array(Sha256Hex).max(NARRATIVE_CASES_MAX),
  // Attack mode's ask of the event lane (src/agent/attack-mode.ts laneWatch): the active cases' lineage keys.
  lane_watch: z
    .strictObject({
      case_ids: z.array(Sha256Hex).max(64),
      lineage_keys: z.array(MemoryLineageKey).max(256),
    })
    .nullable(),
  // HUNT's leads past the bar; the next run seeds a `hunt` case for each (src/run/steps/common.ts runSeeds).
  leads: z.array(LeadRecord).max(LEADS_KEPT_MAX),
  // HARDEN's rows and TRIAGE's suppression rows, in code's order.
  harden: z.array(HardenRecord).max(HARDEN_ROWS_KEPT_MAX),
  // the Fix-now units INVESTIGATE looked at this run (at most five a day) and the sentence code wrote for each.
  vuln_checks: z.array(VulnCheckRecord).max(5).optional(),
  // the first refusal each role's own model calls met this run, one per role in role order. Optional, so a record
  // written before it parses unchanged.
  denied: z.array(AgentDeniedRecord).max(4).optional(),
  // What the next step's schedule reads: when this step started, whether HARDEN ran to its end, the window HUNT looked
  // over whole, and the closed cases HARDEN has run after. Absent on a record written before it, which parses unchanged.
  schedule: z
    .strictObject({
      at: IsoDateTime,
      harden: z.boolean(),
      hunt: z.enum(["hour", "day"]).nullable(),
      closed: z.array(Sha256Hex).max(256),
    })
    .optional(),
  // why the step called no model this run.
  trip: z
    .discriminatedUnion("kind", [
      z.strictObject({ kind: z.literal("tripped"), tripped_by: RunId, until: IsoDateTime }),
      z.strictObject({ kind: z.literal("unknown") }),
    ])
    .optional(),
  // The run's keyed hash (its field-policy key, never in the bucket) over the rest: a reader of the bucket who could
  // put this key first cannot make the next run chain a lower spend or no canary hit.
  mac: KeyedHash,
});
export type AgentsResult = z.infer<typeof AgentsResult>;

// The evidence the follow-up reads added, written once beside the result; its hash is the block's.
export const AgentsAddendum = z.strictObject({
  run_id: RunId,
  events: z.array(EventRecord).max(2_000),
  evidence: z.array(EvidenceRecord).max(2_000),
});
export type AgentsAddendum = z.infer<typeof AgentsAddendum>;

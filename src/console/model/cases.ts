import { z } from "zod";
import { DOMAIN_SHAPED, NAME_MAX, planWordsMismatch } from "../../defend/plan-words.js";
import { CaseEpisodes, CaseHistory } from "../../model/case-index.js";
import { DecisionSignature } from "../../model/decision.js";
import { RuleId } from "../../model/finding.js";
import { AgentDropReason, AgentStop, DecoyOutcome, FollowupReadKind, InvestigationModel } from "../../model/ledger.js";
import { AccountId, FindingId, IsoDateTime, NonNegInt, Region, RunId, Sha256Hex } from "../../model/primitives.js";
import { escHtml } from "../../render/html-escape.js";
import { planHashOf } from "../../verifier/plan/challenge.js";
import {
  PLAN_ACTION_IDS,
  type PlanActionId,
  type ResponsePlan,
  readResponsePlan,
  STAGES,
  TRANCHES,
} from "../../verifier/plan/records.js";
import { failureCopy } from "../words/failure-copy.js";
import { withoutStoredDecoys } from "./decoy-case.js";

// The console's view model (section 3, 4.1, 4.2, A1.5, A3.1 to A3.3): what the incident-first pages draw, under the
// shared names.

// ---- shared closed values ----

export const NOW_STATES = ["not_watching", "blinded", "under_attack", "suspected", "watching"] as const;
export type NowState = (typeof NOW_STATES)[number];
export const CASE_STATUSES = ["active_attack", "suspected", "contained", "closed"] as const;
export type CaseStatus = (typeof CASE_STATUSES)[number];
export const CASE_PHASES = ["live", "quiet", "blind"] as const;
export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Sev = (typeof SEVERITIES)[number];
export const CONFIDENCE_LEVELS = ["proven", "strong", "partial", "weak"] as const;
export type ConfidenceLevel = (typeof CONFIDENCE_LEVELS)[number];
export const ACTOR_KINDS = [
  "principal",
  "session",
  "access_key",
  "source_ip",
  "asn",
  "user_agent",
  "workload",
] as const;
export type ActorKind = (typeof ACTOR_KINDS)[number];
export const ACTOR_ROLES = ["origin", "child", "member", "infrastructure"] as const;
export const ACTOR_ENTRIES = ["lineage", "linked"] as const;
/** What Defend holds an actor as, on the swarm tree and the actors table. */
export const ACTOR_STATES = ["active", "quiet", "held", "isolated", "disabled", "contained"] as const;
export type ActorState = (typeof ACTOR_STATES)[number];
// `stopped`: the keeper stopped the plan's remaining steps before this one started; it never ran.
export const PLAN_STEP_STATUSES = ["pending", "running", "done", "failed", "undone", "stopped"] as const;
export type PlanStepStatus = (typeof PLAN_STEP_STATUSES)[number];
// `stopped`: a keeper's signed stop ended the plan with steps it never started.
export const PLAN_STATES = [
  "drafted",
  "signed",
  "running",
  "done",
  "partly_failed",
  "stopped",
  "expired",
  "superseded",
] as const;
export type PlanState = (typeof PLAN_STATES)[number];
/** Where a case's response stands, as the Now band and the case page say it (A3.1 "response"). */
export const RESPONSE_STATES = [
  "preparing",
  "nothing_to_suggest",
  "ready",
  "running",
  "contained",
  "secure_ready",
  "secured",
  "failed",
] as const;
export type ResponseState = (typeof RESPONSE_STATES)[number];
export const AGENT_STATES = ["on", "rules_only", "budget_reached", "tripped", "refuter_unavailable"] as const;
export const AGENT_JOBS = ["code", "triage", "investigate", "hunt", "harden", "chat", "defend"] as const;
export const CHAT_INTENTS = ["explain", "intercept", "patch", "status"] as const;
export type ChatIntent = (typeof CHAT_INTENTS)[number];

const MAX_TEXT = 600;
const MAX_ESTATE = 512;

// ---- sentences: product words and quarantined estate names ----

/** An estate value an attacker may have chosen. Rendered only through sentenceHtml/sentenceText (quarantineShown). */
export const Estate = z.strictObject({ estate: z.string().min(1).max(MAX_ESTATE) });
export type Estate = z.infer<typeof Estate>;
/** One sentence: the product's own words, with estate names as separate parts. */
export const Sentence = z
  .array(z.union([z.string().max(MAX_TEXT), Estate]))
  .min(1)
  .max(40);
export type Sentence = z.infer<typeof Sentence>;

export const estate = (raw: string): Estate => ({ estate: raw });

/** Product copy that can span more than one stored text part. */
export function sentenceParts(text: string): Sentence {
  const parts: string[] = [];
  for (let i = 0; i < text.length; i += MAX_TEXT) parts.push(text.slice(i, i + MAX_TEXT));
  return parts.length === 0 ? [""] : parts;
}

/** A sentence from a template: `say\`Created ${estate(name)} at 14:02.\`` keeps the name as its own part. */
export function say(strings: TemplateStringsArray, ...parts: readonly (string | number | Estate)[]): Sentence {
  const out: (string | Estate)[] = [];
  strings.forEach((s, i) => {
    if (s !== "") out.push(s);
    const p = parts[i];
    if (p === undefined) return;
    if (typeof p === "object") out.push(p);
    else out.push(String(p));
  });
  return out.length === 0 ? [""] : out;
}

// A quarantined name as markup: the name in a mono chip, its ‹› kept in the text (copy, paste and textContent carry
// them) but drawn only for a screen reader, and a cut name's length after the chip.
const QUARANTINED = /^‹([^‹›]*)›(\(\d+ chars\))?$/;
const NAME_IN_TEXT = /‹([^‹›\n]*)›/g;

export function nameChipHtml(quarantined: string): string {
  const m = QUARANTINED.exec(quarantined);
  if (m === null) return escHtml(quarantined);
  const chip = `<span class="nm"><span class="nm-q">‹</span>${escHtml(m[1] ?? "")}<span class="nm-q">›</span></span>`;
  return m[2] === undefined ? chip : `${chip}${escHtml(m[2])}`;
}

/** Text that already carries quarantined names (sentenceText's output), as HTML: escaped, each ‹name› a chip. */
export function quotedHtml(text: string): string {
  let out = "";
  let at = 0;
  for (const m of text.matchAll(NAME_IN_TEXT)) {
    out += escHtml(text.slice(at, m.index));
    out += nameChipHtml(m[0]);
    at = m.index + m[0].length;
  }
  return out + escHtml(text.slice(at));
}

/**
 * An untrusted name as a page shows it: the same fence and the same spelling as quarantineName, except that a plain
 * space reads as a space (a run of them as one), and a long name ends in an ellipsis with no count. The fence already
 * marks the text as not Warden's own; spelling every space out made a tool's version string read as a fault. Signed
 * words keep quarantineName's exact form.
 */
export function quarantineShown(raw: string): string {
  const points = [...raw.replace(/ {2,}/g, " ")];
  const cut = points.length > NAME_MAX ? points.slice(0, NAME_MAX - 1) : points;
  let shown = cut
    .map((ch) => {
      const cp = ch.codePointAt(0) ?? 0;
      return cp >= 0x20 && cp <= 0x7e ? ch : `⟦U+${cp.toString(16).toUpperCase().padStart(4, "0")}⟧`;
    })
    .join("");
  if (DOMAIN_SHAPED.test(shown)) shown = shown.replaceAll(".", "[.]");
  return points.length > NAME_MAX ? `‹${shown}…›` : `‹${shown}›`;
}

/** The sentence as HTML: product words escaped, every estate name quarantined in ‹›, escaped and drawn as a chip. */
export function sentenceHtml(s: Sentence): string {
  return s.map((p) => (typeof p === "string" ? escHtml(p) : nameChipHtml(quarantineShown(p.estate)))).join("");
}

/** The sentence as text for textContent: estate names quarantined. Never written as markup. */
export function sentenceText(s: Sentence): string {
  return s.map((p) => (typeof p === "string" ? p : quarantineShown(p.estate))).join("");
}

/** An estate name alone, as HTML. */
export function estateHtml(e: Estate): string {
  return nameChipHtml(quarantineShown(e.estate));
}

// ---- evidence ----

/** `ev/<id>`: one verified record a sentence cites. The case page anchors it as `#ev-<id>`. */
export const EvidenceId = z.string().regex(/^ev\/[A-Za-z0-9_-]{1,64}$/, "expected ev/<id>");
export type EvidenceId = z.infer<typeof EvidenceId>;
export const EVIDENCE_SOURCES = [
  "cloudtrail",
  "cloudtrail_data",
  "event_lane",
  "simulator",
  "inventory",
  "flow_logs",
  "k8s_audit",
  "finding",
  "defend_ledger",
] as const;
export const Evidence = z.strictObject({
  id: EvidenceId,
  at: IsoDateTime,
  source: z.enum(EVIDENCE_SOURCES),
  account: AccountId.nullable(),
  region: z.union([Region, z.literal("global")]).nullable(),
  // The AWS event name, the simulator action or the act: a closed-shape code, never estate text.
  name: z.string().regex(/^[A-Za-z0-9:._-]{1,96}$/),
  event_id: z.string().max(128).nullable(),
  // What the record says, in product words with estate names quarantined.
  says: Sentence,
  // The fields AWS wrote that the claim rests on, by field name: source address, user agent, TLS client, …
  fields: z.array(z.strictObject({ field: z.string().regex(/^[A-Za-z0-9_.]{1,64}$/), value: Estate })).max(12),
  actor_ids: z.array(z.string().regex(/^a\/[A-Za-z0-9_-]{1,64}$/)).max(40),
});
export type Evidence = z.infer<typeof Evidence>;

// ---- severity and confidence (A3.3) ----

export const ConfidenceBasis = z.strictObject({
  statements_confirmed: z.number().int().min(0),
  claim_kinds: z.number().int().min(0),
  evidence_records: z.number().int().min(0),
  independent_sources: z.number().int().min(0),
  undecidable: z.number().int().min(0),
});
export type ConfidenceBasis = z.infer<typeof ConfidenceBasis>;
export const Confidence = z.strictObject({ level: z.enum(CONFIDENCE_LEVELS), basis: ConfidenceBasis });
export type Confidence = z.infer<typeof Confidence>;

/** The one fixed line per confidence word (A3.3). */
export const CONFIDENCE_WORDS: Readonly<Record<ConfidenceLevel, string>> = Object.freeze({
  proven: "every fact in the headline is confirmed in records AWS wrote, and the activity was seen",
  strong: "at least three confirmed facts of two kinds, from two independent sources",
  partial: "a confirmed anomaly with corroboration, not yet the whole pattern",
  weak: "one anomaly, uncorroborated",
});

/** "proven: 9 facts from 23 records, 2 sources; 1 could not be checked" */
export function basisWords(c: Confidence): string {
  const b = c.basis;
  const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
  const base = `${c.level}: ${plural(b.statements_confirmed, "fact", "facts")} from ${plural(b.evidence_records, "record", "records")}, ${plural(b.independent_sources, "source", "sources")}`;
  return b.undecidable > 0 ? `${base}; ${b.undecidable} could not be checked` : base;
}

/** A severity as every page shows it: the word, why, and how sure. */
export const SeverityShown = z.strictObject({
  word: z.enum(SEVERITIES),
  because: Sentence,
  confidence: Confidence,
  finding: z
    .strictObject({
      id: FindingId,
      rule: RuleId,
      title: z
        .string()
        .min(1)
        .max(120)
        .regex(/^[^<>@`\r\n]+$/),
    })
    .optional(),
});
export type SeverityShown = z.infer<typeof SeverityShown>;

// ---- actors, swarm, blast radius (A1.5, A1.8) ----

export const ActorId = z.string().regex(/^a\/[A-Za-z0-9_-]{1,64}$/, "expected a/<id>");
export const Actor = z.strictObject({
  actor_id: ActorId,
  kind: z.enum(ACTOR_KINDS),
  // Quarantined: an ARN's last segment, a key id, an address, a user agent. Rendered only as an estate name.
  value: Estate,
  // What kind of thing it is in AWS words ("IAM user", "Lambda function"), product words.
  what: z.string().max(64),
  account: AccountId.nullable(),
  first_seen: IsoDateTime,
  last_seen: IsoDateTime,
  entry: z.enum(ACTOR_ENTRIES),
  role_in_case: z.enum(ACTOR_ROLES),
  generation: z.number().int().min(0).max(32).nullable(),
  parent: ActorId.nullable(),
  state: z.enum(ACTOR_STATES),
  evidence: z.array(EvidenceId).min(1).max(64),
});
export type Actor = z.infer<typeof Actor>;

// Lineage edges (AWS-written creator, key and session fields) and the coordination kinds that only link an actor by
// behaviour: `coordinated` when the kind is not named, else the claim that joined it.
export const SWARM_LINEAGE_EDGES = ["created", "minted", "assumed", "launched", "passed_role"] as const;
export const SWARM_LINK_EDGES = [
  "coordinated",
  "same_tooling",
  "lockstep",
  "overlapping_sessions",
  "same_origin_asn",
] as const;
export const SWARM_EDGE_KINDS = [...SWARM_LINEAGE_EDGES, ...SWARM_LINK_EDGES] as const;
export const SwarmNode = z.strictObject({
  actor_id: ActorId,
  generation: z.number().int().min(0).max(32),
  state: z.enum(ACTOR_STATES),
  appeared_at: IsoDateTime,
  // Set when Defend's hold on it was confirmed.
  contained_at: IsoDateTime.nullable(),
});
export const SwarmEdge = z.strictObject({
  from: ActorId,
  to: ActorId,
  how: z.enum(SWARM_EDGE_KINDS),
  evidence: EvidenceId,
});
export const SwarmView = z.strictObject({
  nodes: z.array(SwarmNode).max(200),
  edges: z.array(SwarmEdge).max(400),
  generations: z.number().int().min(0).max(32),
  still_growing: z.boolean(),
  // The coordination the swarm bar met (A1.8): one tooling fingerprint, shared networks, cadence.
  coordination: z.array(Sentence).max(8),
});
export type SwarmView = z.infer<typeof SwarmView>;

export const JEWEL_CLASSES = ["data", "signing_key", "audit_log", "admin_principal", "funds", "secret"] as const;
export const BlastRadius = z.strictObject({
  basis: z.enum(["graph", "simulator", "tier_only"]),
  jewels: z
    .array(
      z.strictObject({
        jewel: Estate,
        class: z.enum(JEWEL_CLASSES),
        how: Sentence,
        certainty: z.enum(["seen", "allowed", "possible"]),
        since: IsoDateTime,
        evidence: z.array(EvidenceId).max(16),
      }),
    )
    .max(20),
  observed_count: z.number().int().positive().optional(),
  // Every jewel the policy simulator was asked about, and how many it allowed no access to. Absent: not recorded.
  tested_count: z.number().int().min(0).optional(),
  denied_count: z.number().int().min(0).optional(),
  observed_ids: z.array(Sha256Hex).max(100000).optional(),
  principal_ids: z.array(Sha256Hex).max(100000).optional(),
  jewel_ids: z.array(Sha256Hex.nullable()).max(20).optional(),
  hidden_ids: z.array(Sha256Hex).max(100000).optional(),
  evaluations: z.record(Sha256Hex, z.boolean()).optional(),
  // Things in reach the list leaves out past its limit.
  hidden_count: z.number().int().positive().optional(),
  principals_reachable: z.number().int().min(0),
  complete: z.boolean(),
  missing: z.array(Sentence).max(12),
});
export type BlastRadius = z.infer<typeof BlastRadius>;

// ---- timeline, narrative, agent activity ----

export const TRAIL_STOP_CALLS: ReadonlySet<string> = new Set(["StopLogging", "DeleteTrail", "PutEventSelectors"]);

export const TimelineEntry = z.strictObject({
  id: z.string().regex(/^t\/[A-Za-z0-9_-]{1,64}$/),
  at: IsoDateTime,
  sentence: Sentence,
  cites: z.array(EvidenceId).min(1).max(16),
  actor_ids: z.array(ActorId).max(40),
  // code: a code statement; agent: a confirmed agent statement; follow_up_read: found by a follow-up read; defend: an act.
  proposed_by: z.enum(["code", "agent", "follow_up_read", "defend"]),
});
export type TimelineEntry = z.infer<typeof TimelineEntry>;

/** An agent-written slot sentence that passed both checks (A1.10), with its cite markers. */
export const NarrativeSentence = z.strictObject({ sentence: Sentence, cites: z.array(EvidenceId).min(1).max(8) });

/** What the agent or code did, when, why, on what evidence: the "Handled by Warden" feed and the case's log. */
export const AgentActivity = z.strictObject({
  id: z.string().regex(/^act\/[A-Za-z0-9_-]{1,64}$/),
  at: IsoDateTime,
  job: z.enum(AGENT_JOBS),
  what: Sentence,
  why: Sentence,
  evidence: z.array(EvidenceId).max(16),
  case_id: Sha256Hex.nullable(),
  // The model role that did it ("lead", "triage", "hunt"), or null for code.
  role: z.enum(["lead", "triage", "hunt", "refuter"]).nullable(),
});
export type AgentActivity = z.infer<typeof AgentActivity>;

// ---- plans and their execution ----

/** record, read by its own reader, with the preview held to planWords. */
export const ResponsePlanRecord = z.custom<ResponsePlan>(
  (v) => readResponsePlan(v).ok && planWordsMismatch(v as ResponsePlan) === null,
  "a response plan the plan reader accepts, with the fixed words for its body",
);

export const PlanStepRun = z.strictObject({
  n: z.number().int().min(1).max(60),
  status: z.enum(PLAN_STEP_STATUSES),
  started_at: IsoDateTime.nullable(),
  finished_at: IsoDateTime.nullable(),
  // What happened, in product words: "Confirmed by CloudTrail DetachUserPolicy 3 s later."
  result: Sentence.nullable(),
  evidence: z.array(EvidenceId).max(8),
});
export type PlanStepRun = z.infer<typeof PlanStepRun>;

export const PlanExecution = z.strictObject({
  state: z.enum(PLAN_STATES),
  signed_at: IsoDateTime.nullable(),
  // The keeper's display name as the roster holds it: product data, not estate text.
  signed_by: z.string().max(128).nullable(),
  steps: z.array(PlanStepRun).max(60),
  follow: z
    .strictObject({ armed: z.boolean(), until: IsoDateTime, contained: z.number().int().min(0), max: z.number().int() })
    .nullable(),
});
export type PlanExecution = z.infer<typeof PlanExecution>;

export const PlanView = z.strictObject({
  plan_id: z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/),
  plan_sha256: Sha256Hex,
  case_id: Sha256Hex,
  stage: z.enum(["contain", "secure"]),
  // Why this plan exists in one product sentence ("Contain the 9 actors of this case").
  title: Sentence,
  plan: ResponsePlanRecord,
  execution: PlanExecution,
  supersedes: z
    .string()
    .regex(/^[0-9A-HJKMNP-TV-Z]{26}$/)
    .nullable(),
});
export type PlanView = z.infer<typeof PlanView>;

// the plan Defend would run, built in preview mode by the scanner on an install where Defend is off
// (src/run/defend-preview.ts).
export const PREVIEW_CHECK_WORDS = "Defend checks this live before it acts.";
export const PreviewStep = z.strictObject({
  n: z.number().int().min(1).max(60),
  stage: z.enum(STAGES),
  // Task containment needs a live ownership check. The scanner cannot produce a task preview.
  act: z.enum(PLAN_ACTION_IDS.filter((id) => id !== "aws.ecs.task.isolate") as [PlanActionId, ...PlanActionId[]]),
  // The target's name as the side table shows it: estate text, fenced wherever it is drawn.
  target: Estate,
  account: AccountId,
  tranche: z.enum(TRANCHES),
  time_box_s: z
    .number()
    .int()
    .min(60)
    .max(72 * 3600),
  dry_run: z.literal("not_run"),
  check: z.literal("live_before_act"),
});
export type PreviewStep = z.infer<typeof PreviewStep>;
export const PreviewView = z.strictObject({
  case_id: Sha256Hex,
  part: z.number().int().min(1).max(20),
  parts: z.number().int().min(1).max(20),
  title: Sentence,
  signable: z.literal(false),
  steps: z.array(PreviewStep).min(1).max(60),
});
export type PreviewView = z.infer<typeof PreviewView>;

// ---- the case (section 3) ----

export const DARK_SOURCE_KINDS = [
  "trail",
  "data_events",
  "eks_audit",
  "flow_logs",
  "detector",
  "recorder",
  "event_lane",
] as const;
export type DarkSourceKind = (typeof DARK_SOURCE_KINDS)[number];
export const DarkSource = z.strictObject({
  kind: z.enum(DARK_SOURCE_KINDS),
  // The source's own name (a trail's, a cluster's): estate text, quarantined wherever it is drawn.
  name: Estate,
  from: IsoDateTime,
  // Code found the stop made by an actor of this case (StopLogging by a lineage key), not by someone else.
  by_case_actor: z.boolean(),
  // What Warden reads instead while it is dark, or null when nothing stands in.
  fallback: z.enum(["event_history"]).nullable(),
});
export type DarkSource = z.infer<typeof DarkSource>;

export const Case = z.strictObject({
  case_id: Sha256Hex,
  origin: z.literal("model-found").optional(),
  merged_from: z.array(Sha256Hex).max(32),
  opened_at: IsoDateTime,
  updated_at: IsoDateTime,
  // When the open attack began, the instant the Under attack mail dates it from; read only while the case is one.
  active_since: IsoDateTime.optional(),
  episodes: CaseEpisodes.optional(),
  history: CaseHistory.optional(),
  status: z.enum(CASE_STATUSES),
  phase: z.enum(CASE_PHASES),
  severity: SeverityShown,
  headline: Sentence,
  // [] when the agents are off; narrative_off then says why.
  narrative: z.array(NarrativeSentence).max(24),
  narrative_off: Sentence.nullable(),
  timeline: z.array(TimelineEntry).max(500),
  actors: z.array(Actor).max(200),
  swarm: SwarmView.nullable(),
  blast_radius: BlastRadius,
  confidence: Confidence,
  could_not_check: z.array(Sentence).max(16),
  exposed_count: z.number().int().positive().optional(),
  still_exposed: z.array(z.strictObject({ what: Sentence, do: Sentence })).max(16),
  // whether the lineage's object reads could be checked (data events on). False puts "could not check object
  // reads" beside Still exposed, so an empty list never reads as nothing taken.
  object_reads_checked: z.boolean(),
  holds_expire_at: IsoDateTime.nullable(),
  // Blinded: each covering log source that went dark while this case was open, from the coverage phase's
  // closed source kinds (intel/coverage-phase.ts). Absent on a case the source has no such fact for; a `blind` phase
  // with none of these is still Blinded, said without a name.
  dark: z.array(DarkSource).max(12).optional(),
  // Each covering log source not read over the actors' span (a capped or failed read): Blinded, never "went dark".
  unread: z
    .array(z.strictObject({ kind: z.enum(DARK_SOURCE_KINDS), name: Estate }))
    .max(12)
    .optional(),
  findings: z.array(FindingId).max(500),
  evidence: z.array(Evidence).max(1000),
  evidence_review: z
    .strictObject({ digest: z.string().regex(/^[A-Za-z0-9_-]{43}$/), count: z.number().int().nonnegative() })
    .optional(),
  response: z.strictObject({
    state: z.enum(RESPONSE_STATES),
    contain_plan_id: z.string().nullable(),
    secure_plan_id: z.string().nullable(),
    scan: z
      .discriminatedUnion("mode", [
        z.strictObject({
          mode: z.literal("watch"),
          at: IsoDateTime,
          preview: z.enum(["built", "empty", "unavailable"]),
        }),
        z.strictObject({ mode: z.literal("defend"), at: IsoDateTime }),
      ])
      .optional(),
    // Why nothing is suggested, when that is the state.
    not_suggested: Sentence.nullable(),
  }),
  agent: z.strictObject({
    investigated: z.boolean(),
    turns: z.number().int().min(0),
    dropped: z.record(z.string().regex(/^[a-z_]{1,32}$/), z.number().int().min(0)),
    models: z.array(z.string().max(96)).max(8),
  }),
});
export type Case = z.infer<typeof Case>;

// ---- the Now state (A3.1) ----

export const NowView = z.strictObject({
  state: z.enum(NOW_STATES),
  since: IsoDateTime.nullable(),
  headline: Sentence,
  // Not watching and Blinded: the cause and the fix. Watching: the measured scope.
  cause: Sentence.nullable(),
  fix: Sentence.nullable(),
  last_full_read_at: IsoDateTime.nullable(),
  last_event_at: IsoDateTime.nullable(),
  scope: z.strictObject({
    accounts: z.number().int().min(0),
    regions: z.number().int().min(0),
    clusters: z.number().int().min(0),
    not_visible: z.array(Sentence).max(12),
  }),
});
export type NowView = z.infer<typeof NowView>;

/** The Now state's precedence (A3.1): not watching, blinded, under attack, suspected, watching. Code only. */
export function nowStateOf(input: { watching: boolean; cases: readonly Pick<Case, "status" | "phase">[] }): NowState {
  if (!input.watching) return "not_watching";
  const open = input.cases.filter((c) => c.status !== "closed");
  if (open.some((c) => c.phase === "blind")) return "blinded";
  if (open.some((c) => c.status === "active_attack")) return "under_attack";
  if (open.some((c) => c.status === "suspected")) return "suspected";
  return "watching";
}

// ---- the home page's lists ----

/** A console path the row links to: same-origin, no scheme, no query beyond a fragment. */
export const ConsolePath = z.string().regex(/^\/[A-Za-z0-9/_.-]{0,200}(#[A-Za-z0-9_-]{1,80})?$/);

export const NeedsYou = z.strictObject({
  id: z.string().regex(/^n\/[A-Za-z0-9_-]{1,64}$/),
  kind: z.enum(["sign_plan", "keeper_task", "contested", "expiring_hold", "look_at_case", "enable_feature"]),
  sentence: Sentence,
  // Why it needs a person rather than the agent.
  why: Sentence,
  href: ConsolePath,
  urgency: z.enum(["now", "today", "this_week"]),
  case_id: Sha256Hex.nullable(),
  since: IsoDateTime,
});
export type NeedsYou = z.infer<typeof NeedsYou>;

export const Handled = z.strictObject({
  id: z.string().regex(/^h\/[A-Za-z0-9_-]{1,64}$/),
  kind: z.enum([
    "investigating",
    "hold_running",
    "follow_armed",
    "triage_cleared",
    "proposal_drafted",
    "plan_executed",
    "hunting",
  ]),
  sentence: Sentence,
  // A fact, never "safe": "matches 22 of 30 days of history".
  basis: Sentence,
  at: IsoDateTime,
  until: IsoDateTime.nullable(),
  evidence: z.array(EvidenceId).max(8),
  case_id: Sha256Hex.nullable(),
});
export type Handled = z.infer<typeof Handled>;

export const POSTURE_THEMES = ["identity", "exposure", "logging", "clusters", "data"] as const;
export const PostureStory = z.strictObject({
  story_id: z.string().regex(/^p\/[A-Za-z0-9_-]{1,64}$/),
  rank: z.number().int().min(1),
  theme: z.enum(POSTURE_THEMES),
  severity: SeverityShown,
  sentence: Sentence,
  why: Sentence,
  fix: Sentence,
  // What signing the fix closes.
  closes: z.strictObject({ findings: z.number().int().min(0), paths: z.number().int().min(0) }),
  finding_ids: z.array(FindingId).max(200),
});
export type PostureStory = z.infer<typeof PostureStory>;

// the tally behind the Risks page's themes (A3.2 item 4), counted by code from the scheduled run's open posture
// findings.
const TallyInt = z.number().int().min(0).max(1_000_000);
export const PostureTheme = z.strictObject({
  theme: z.enum(POSTURE_THEMES),
  open: z.strictObject({
    critical: TallyInt,
    high: TallyInt,
    medium: TallyInt,
    low: TallyInt,
    info: TallyInt,
  }),
  trend: z.array(TallyInt).max(30),
  opened: TallyInt,
  closed: TallyInt,
});
export type PostureTheme = z.infer<typeof PostureTheme>;

export const PostureView = z.strictObject({
  // The start of the week the change is counted over.
  since: IsoDateTime,
  themes: z.array(PostureTheme).max(POSTURE_THEMES.length),
  // Stories not in last week's ranking, and how many of last week's are gone.
  new_stories: z.array(z.string().regex(/^p\/[A-Za-z0-9_-]{1,64}$/)).max(20),
  gone_stories: TallyInt,
});
export type PostureView = z.infer<typeof PostureView>;

// ---- triage calls for the findings drill-down ----

/** Mirrors agent/turn.ts TriageCall's calls (src/model/agent-memory.ts MEMORY_CALLS). */
export const TRIAGE_CALLS = ["matches_history", "needs_look", "part_of_case", "escalate"] as const;
const HistoryDays = z.number().int().min(0).max(400);
/** agent/jobs/triage.ts HistoryFact: the counted fact a matches_history call is shown as. Counts only, no text. */
export const HistoryFactView = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("seen_before"),
    network_days: HistoryDays,
    fingerprint_days: HistoryDays,
    of_days: HistoryDays,
  }),
  z.strictObject({ kind: z.literal("deployer_iac") }),
  z.strictObject({ kind: z.literal("keeper_disposition") }),
]);
/** A triage unit's key, as code built it (agent/jobs/triage.ts triageUnits): a lineage key or a rule and dimension. */
export const TriageUnitKey = z
  .string()
  .regex(/^(?:(?:credential_lineage|session_lineage):[0-9a-f]{32}|rule:V-[0-9]{3}[a-z]?\|[a-z_]{1,32})$/);
/**
 * One triage unit's call over its findings. The unit and its members are code's; only the call is a model's, and the
 * console uses it for words alone: it never decides which rows a page shows (Principle 1).
 */
export const TriageRow = z.strictObject({
  unit_key: TriageUnitKey,
  finding_ids: z.array(FindingId).min(1).max(200),
  call: z.enum(TRIAGE_CALLS),
  fact: HistoryFactView.nullable(),
  contested: z.boolean(),
});
export type TriageRow = z.infer<typeof TriageRow>;

// ---- HARDEN's rows for the Harden page (item 5) ----

/** model/agents-result.ts HARDEN_KINDS: the kinds of unsigned proposal. */
export const HARDEN_VIEW_KINDS = ["posture.fix", "rule.tighten", "rule.instance", "suppression", "rule.draft"] as const;
/**
 * What the second model made of a proposal: Checked (it argued against it and code confirmed nothing), Contested (code
 * confirmed a counter-fact), Not checked (no refuter pass applies, or the second model was down).
 */
export const REFUTER_STATES = ["checked", "contested", "not_checked"] as const;
export type RefuterState = (typeof REFUTER_STATES)[number];

/** One unsigned proposal, as the snapshot's builder maps the agents' HARDEN record (model/agents-result.ts). */
export const HardenView = z
  .strictObject({
    id: Sha256Hex,
    kind: z.enum(HARDEN_VIEW_KINDS),
    findings: z.array(FindingId).max(64),
    why: z.array(Sentence).max(6),
    refuter: z.enum(REFUTER_STATES),
    counter: z.array(z.string().regex(/^[a-z_]{1,32}$/)).max(4),
    // Contested only: the signature needs the tick box "I read the counter-evidence", which is part of the signed body.
    requires_counter_ack: z.boolean(),
    rule: z
      .string()
      .regex(/^V-[0-9]{3}[a-z]?$/)
      .nullable(),
    // A suppression's exact subject, fenced.
    subject: Estate.nullable(),
    expires_days: z.number().int().min(1).max(30).nullable(),
    // A tightening: the setting and the value, with the number of past findings it would have quieted or kept (its replay).
    setting: z
      .string()
      .regex(/^[a-z0-9_.]{1,64}$/)
      .nullable(),
    value: z.number().finite().nullable(),
    replay_count: z.number().int().min(0).nullable(),
    // A posture fix: the template's own words, never model text.
    fix: Sentence.nullable(),
  })
  .refine(
    (r) =>
      r.requires_counter_ack === (r.refuter === "contested") &&
      (r.refuter === "contested") === r.counter.length > 0 &&
      (r.kind === "suppression") === (r.subject !== null && r.expires_days !== null) &&
      (r.kind === "rule.tighten") === (r.setting !== null && r.value !== null && r.replay_count !== null),
  );
export type HardenView = z.infer<typeof HardenView>;

// ---- what Warden costs (4.1 item 6) ----

export const CostLine = z.strictObject({
  id: z.string().regex(/^[a-z0-9_-]{1,48}$/),
  // Warden's own resources: names are the product's, never estate text.
  item: z.string().max(120),
  place: z.enum(["hub", "cluster", "member", "edge", "bedrock", "defend"]),
  why: z.string().max(300),
  usd_month: z.number().min(0).nullable(),
  basis: z.string().max(200),
});
export type CostLine = z.infer<typeof CostLine>;
export const Footprint = z.strictObject({
  lines: z.array(CostLine).max(80),
  usd_month_fixed: z.number().min(0),
  usage_note: z.string().max(300),
  price_source: z.string().max(200),
  models: z.strictObject({
    today_usd: z.number().min(0),
    ceiling_day_usd: z.number().min(0),
    // The extra ceiling that applies only while an attack is in progress (A1.12).
    attack_ceiling_day_usd: z.number().min(0),
    month_estimate_usd: z.number().min(0),
    estimate_basis: z.string().max(200),
    // Model spend per UTC day, oldest first, the last up to 7 whole days from the chained ledger (costs the month from
    // these in code; home/costs.ts). Absent on a source that does not keep them.
    last_7_days_usd: z.array(z.number().min(0)).max(7).optional(),
  }),
});
export type Footprint = z.infer<typeof Footprint>;

// ---- what the account could enable (4.1 item 7) ----

export const Feature = z.strictObject({
  feature_id: z.string().regex(/^[a-z0-9_-]{1,48}$/),
  title: z.string().max(120),
  state: z.enum(["off", "partial", "on"]),
  adds: z.string().max(400),
  // Monthly cost range; null where no figure can be stood behind.
  usd_month: z.strictObject({ low: z.number().min(0), high: z.number().min(0) }).nullable(),
  price_basis: z.string().max(200),
  how: z.string().max(300),
});
export type Feature = z.infer<typeof Feature>;

// ---- the agent line ----

export const AgentLine = z.strictObject({
  state: z.enum(AGENT_STATES),
  why: z.string().max(300),
  models: z.array(
    z.strictObject({
      role: z.enum(["lead", "triage", "hunt", "refuter"]),
      model: z.union([z.string().max(96), InvestigationModel]),
    }),
  ),
  lanes: z
    .array(
      z.strictObject({
        role: z.enum(["lead", "triage", "hunt", "refuter"]),
        revision: Sha256Hex,
        model: InvestigationModel,
        label: z.enum(["Measured by Warden", "Customer choice"]),
        usage: z
          .strictObject({
            day: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
            input: NonNegInt,
            output: NonNegInt,
            microusd: NonNegInt.nullable(),
          })
          .nullable()
          .optional(),
        status: z.enum([
          "waiting",
          "ready",
          "pending",
          "route",
          "budget",
          "denied",
          "invalid-schema",
          "unknown",
          "throttled",
          "transient",
        ]),
      }),
    )
    .max(4)
    .optional(),
  today_usd: z.number().min(0),
  ceiling_day_usd: z.number().min(0),
  // Set when the hub grants the agents no model (AGENT_NO_MODEL_GRANTED): every page says so in the same words.
  off: z.literal("no_model_granted").optional(),
});
export type AgentLine = z.infer<typeof AgentLine>;

// (item 7, 4.6): what the Agents page shows beyond the line.
export const AGENT_CEILINGS = ["day", "attack_day", "followup_gb", "chat_keeper_day"] as const;
export const AGENT_RUNS_SHOWN = 20;
export const AgentsRunView = z.strictObject({
  run_id: RunId,
  at: IsoDateTime,
  jobs: z
    .array(
      z.strictObject({
        job: z.enum(["triage", "investigate", "hunt", "harden", "chat"]),
        items: NonNegInt,
        turns: NonNegInt,
      }),
    )
    .max(5),
  stops: z.partialRecord(AgentStop, NonNegInt),
  drops: z.partialRecord(AgentDropReason, NonNegInt),
  decoy_outcome: DecoyOutcome,
  transcripts: z.array(Sha256Hex).max(256),
  transcripts_elided: NonNegInt,
});
export type AgentsRunView = z.infer<typeof AgentsRunView>;
export const AgentsView = z.strictObject({
  roles: z
    .array(
      z.strictObject({
        role: z.enum(["lead", "triage", "hunt", "refuter"]),
        // null: the role is off (no model chosen or signed off).
        model: InvestigationModel.nullable(),
        // Bedrock model invocation logging in the hub region, as the run read it.
        logging: z.enum(["on", "off", "unknown"]),
      }),
    )
    .max(4),
  ceilings: z
    .array(z.strictObject({ ceiling: z.enum(AGENT_CEILINGS), spent: z.number().min(0), limit: z.number().min(0) }))
    .max(AGENT_CEILINGS.length),
  calls: NonNegInt,
  drops: z.partialRecord(AgentDropReason, NonNegInt),
  decoys: z.partialRecord(DecoyOutcome, NonNegInt),
  followups: z.partialRecord(FollowupReadKind, NonNegInt),
  runs: z.array(AgentsRunView).max(AGENT_RUNS_SHOWN),
  // each role whose model call AWS refused on the last run, with the sentence that names the policy type, the Regions
  // and the CloudTrail check. Absent when none was refused.
  denied: z
    .array(
      z.strictObject({ role: z.enum(["lead", "triage", "hunt", "refuter"]), sentence: z.string().min(1).max(800) }),
    )
    .max(4)
    .optional(),
  // the trip the last agents step recorded (src/model/agents-result.ts `trip`). Absent when it was not stopped.
  trip: z
    .discriminatedUnion("kind", [
      z.strictObject({ kind: z.literal("tripped"), tripped_by: RunId, until: IsoDateTime }),
      z.strictObject({ kind: z.literal("unknown") }),
    ])
    .optional(),
});
export type AgentsView = z.infer<typeof AgentsView>;

// ---- chat ----

const ChatRecordLink = z
  .string()
  .regex(
    /^\/(?:c\/[0-9a-f]{64}(?:#(?:ev|actor)-[A-Za-z0-9_-]{1,64})?|runs\/[0-9A-HJKMNP-TV-Z]{26}|f\/[1-9A-HJ-NP-Za-km-z]{10}|vulnerabilities(?:\/a\/[A-Za-z0-9._:-]{1,64})?|cases|findings|settings#watching|install#(?:footprint|health)|chat)$/,
  );

/** What the responder answers: product sentences, the records they cite, and any existing plan it names. */
export const ChatAnswer = z
  .strictObject({
    answer: z.array(Sentence).min(1).max(24),
    cited: z.array(EvidenceId).max(40),
    records: z.array(z.array(ChatRecordLink).min(1).max(16)).max(24).optional(),
    intent: z.enum(CHAT_INTENTS),
    // The plan code drafted or found for an intercept or a patch; null otherwise. Signing it is the signer's ceremony.
    plan_id: z
      .string()
      .regex(/^[0-9A-HJKMNP-TV-Z]{26}$/)
      .nullable(),
    // What the answer could not check, said rather than dropped.
    could_not_check: z.array(Sentence).max(8),
  })
  .refine(
    (a) =>
      a.records === undefined ||
      (a.records.length === a.answer.length &&
        (a.intent === "explain" || a.intent === "status") &&
        a.plan_id === null &&
        a.cited.length === 0 &&
        a.could_not_check.length === 0),
  );
export type ChatAnswer = z.infer<typeof ChatAnswer>;

export const ChatTurn = z.strictObject({
  id: z.string().regex(/^chat\/[A-Za-z0-9_-]{1,64}$/),
  at: IsoDateTime,
  // The keeper's words are the only instruction input; they are shown back escaped, as text.
  question: z.string().min(1).max(1000),
  answer: ChatAnswer,
  case_id: Sha256Hex.nullable(),
});
export type ChatTurn = z.infer<typeof ChatTurn>;

/** What the responder may read: the live records and the turn's case. Never the estate beyond them. */
export interface ChatContext {
  readonly snapshot: LiveSnapshot;
  readonly case_id: string | null;
  readonly history: readonly ChatTurn[];
  readonly now: Date;
  // Who asked, as a ledger token: the key of the per-keeper daily chat ceiling. Never shown.
  readonly keeper: string;
}

export interface ChatResponder {
  ask(question: string, context: ChatContext): Promise<ChatAnswer>;
}

// ---- the snapshot: everything the pages need ----

export const RANKED_FINDING_IDS_MAX = 5000;

export { LIVE_SNAPSHOT_READ_MAX_BYTES } from "../../model/live-snapshot.js";

// The scheduled post-quantum readiness report as the console holds it. At rest it lives in its own sibling object
// (reach-storage.ts), never inside the stored snapshot, whose shape previous readers already accept.
const PqReadinessItem = z.strictObject({
  rule: z.string().regex(/^[a-z0-9-]{1,32}$/),
  resource: z.string().regex(/^[a-f0-9]{32}$/),
  status: z.enum(["observed", "provider-fixed", "offline", "not-collected", "unavailable"]),
  algorithm: z.string().min(1).max(128),
  remedy: z.string().min(1).max(400),
  detail: z.string().min(1).max(160).optional(),
});
export const PqReadiness = z.strictObject({
  items: z.array(PqReadinessItem).max(1000),
  // Rows past the panel's preview, kept beside it so the complete report stays retrievable from the stored
  // sibling. Absent: every row is in `items`, or the row sits past this store's bound and only `more` counts it.
  overflow: z.array(PqReadinessItem).max(9000).optional(),
  unread: z.array(z.strictObject({ surface: z.string().min(1).max(80), text: z.string().min(1).max(400) })).max(12),
  total: NonNegInt,
  more: NonNegInt,
  // Every status count over the full report, counted before the preview was cut. Absent on reports recorded
  // before the counts were kept; the panel then counts the rows it holds.
  counts: z
    .strictObject({
      observed: NonNegInt,
      providerFixed: NonNegInt,
      offline: NonNegInt,
      unavailable: NonNegInt,
      notCollected: NonNegInt,
    })
    .optional(),
  // The stored report exists but could not be read back whole: the panel shows that gap, never a silent zero.
  report_unread: z.literal(true).optional(),
  // The run recorded a report whose stored object has not landed yet (pending) or whose write failed
  // (failed): the panel names that state instead of drawing nothing.
  report_state: z.enum(["pending", "failed"]).optional(),
  // A report retained from an earlier full scan on a later snapshot: the scan that recorded it, by its run
  // and its time, so its rows are never shown as the later run's own.
  source_version: z
    .string()
    .regex(/^[A-Za-z0-9._-]{1,64}$/)
    .optional(),
  source_at: IsoDateTime.optional(),
});
export type PqReadiness = z.infer<typeof PqReadiness>;
/**
 * The readiness report at rest: the recorded rows plus the snapshot version that recorded them. The
 * restore-time annotations (unread, pending or failed, and a retained report's source) are the console
 * view's alone and are never stored in the document.
 */
export const PqReadinessDoc = PqReadiness.omit({
  report_unread: true,
  report_state: true,
  source_version: true,
  source_at: true,
}).extend({ version: z.string().regex(/^[A-Za-z0-9._-]{1,64}$/) });

/**
 * The publication outcome of one run's readiness report, at rest beside it. `saved` with a source names the
 * earlier full scan whose report this run retains: the rows stay under that scan's own key and version.
 */
export const PqReadinessOutcome = z.union([
  z.strictObject({
    state: z.literal("saved"),
    source_version: z.string().regex(/^[A-Za-z0-9._-]{1,64}$/),
    source_at: IsoDateTime,
  }),
  z.strictObject({ state: z.literal("saved") }),
  z.strictObject({
    state: z.literal("failed"),
    reason: z.enum(["write failed", "write refused", "superseded", "timed out"]),
  }),
]);
export type PqReadinessOutcome = z.infer<typeof PqReadinessOutcome>;

export const LiveSnapshot = z.strictObject({
  v: z.literal(1),
  version: z.string().regex(/^[A-Za-z0-9._-]{1,64}$/),
  at: IsoDateTime,
  // "Demo accounts" on fixtures; null on an install.
  label: z.string().max(40).nullable(),
  now: NowView,
  cases: z.array(Case).max(50),
  advisory_cases: z
    .array(Case.extend({ origin: z.literal("model-found") }))
    .max(30)
    .optional(),
  plans: z.array(PlanView).max(20),
  // the locked preview of each open case, on an install where Defend is off. Absent: none was built.
  previews: z.array(PreviewView).max(20).optional(),
  activity: z.array(AgentActivity).max(500),
  needs_you: z.array(NeedsYou).max(50),
  handled: z.array(Handled).max(100),
  posture: z.array(PostureStory).max(20),
  risk_ranking: z
    .strictObject({
      started_at: IsoDateTime,
      count: TallyInt,
      gaps: z.array(Sentence).max(12),
      remaining: z.array(FindingId).max(RANKED_FINDING_IDS_MAX).optional(),
    })
    .optional(),
  // the themes' tally and the week's change. Absent until the daily run writes them; the page says so.
  posture_view: PostureView.optional(),
  // The scheduled post-quantum readiness report: every item the run read, its exact setting and remedy, and what
  // scheduled runs cannot read. Absent until a run records it; the Risks page then draws the full table.
  pq_readiness: PqReadiness.optional(),
  footprint: Footprint,
  features: z.array(Feature).max(20),
  agent: AgentLine,
  // the triage calls of this run's units, for the findings drill-down. Absent until the agents write them.
  triage: z.array(TriageRow).max(500).optional(),
  // the unsigned HARDEN proposals, in code's order. Absent until the agents write them; the page says so.
  harden: z.array(HardenView).max(32).optional(),
  // the Agents page's roles, ceilings, drops and last job runs. Absent until the agents write them; the page says so.
  agents_view: AgentsView.optional(),
});
export type LiveSnapshot = z.infer<typeof LiveSnapshot>;

export type SnapshotRead = { ok: true; value: LiveSnapshot } | { ok: false; path: string };

/** The snapshot for a reader that shows it as it stands: what an older release named in a case about a decoy is left out. */
export function readSnapshot(v: unknown): SnapshotRead {
  const read = readStoredSnapshot(v);
  return read.ok ? { ok: true, value: withoutStoredDecoys(read.value) } : read;
}

/**
 * The seam: a snapshot is read strictly, its plans' hashes recomputed, its cross-references resolved. The first fault
 * answers its path by field names, never a value. For a writer, which stores the record again, and for a page that asks
 * who called first (decoy-callers.ts namedCases).
 */
export function readStoredSnapshot(v: unknown): SnapshotRead {
  const r = LiveSnapshot.safeParse(v);
  if (!r.success) return { ok: false, path: r.error.issues[0]?.path.join(".") ?? "" };
  const s = r.data;
  for (const [i, p] of s.plans.entries()) {
    if (planHashOf(p.plan) !== p.plan_sha256) return { ok: false, path: `plans.${i}.plan_sha256` };
    if (p.plan.plan_id !== p.plan_id || p.plan.case_id !== p.case_id) return { ok: false, path: `plans.${i}.plan_id` };
    if (p.execution.steps.length !== 0 && p.execution.steps.length !== p.plan.steps.length) {
      return { ok: false, path: `plans.${i}.execution.steps` };
    }
  }
  for (const [i, c] of s.cases.entries()) {
    const ids = new Set(c.actors.map((a) => a.actor_id));
    const ev = new Set(c.evidence.map((e) => e.id));
    for (const [j, t] of c.timeline.entries()) {
      if (t.cites.some((e) => !ev.has(e))) return { ok: false, path: `cases.${i}.timeline.${j}.cites` };
      if (t.actor_ids.some((a) => !ids.has(a))) return { ok: false, path: `cases.${i}.timeline.${j}.actor_ids` };
    }
    for (const [j, n] of (c.swarm?.nodes ?? []).entries()) {
      if (!ids.has(n.actor_id)) return { ok: false, path: `cases.${i}.swarm.nodes.${j}.actor_id` };
    }
    for (const id of [c.response.contain_plan_id, c.response.secure_plan_id]) {
      if (id !== null && !s.plans.some((p) => p.plan_id === id)) return { ok: false, path: `cases.${i}.response` };
    }
  }
  // A preview names a case of this snapshot, and never a case a real plan already answers.
  for (const [i, p] of (s.previews ?? []).entries()) {
    if (!s.cases.some((c) => c.case_id === p.case_id)) return { ok: false, path: `previews.${i}.case_id` };
    if (s.plans.some((x) => x.case_id === p.case_id)) return { ok: false, path: `previews.${i}.case_id` };
    if (p.steps.some((x, j) => x.n !== j + 1) || p.part > p.parts) return { ok: false, path: `previews.${i}.steps` };
  }
  const pv = s.posture_view;
  if (pv !== undefined) {
    if (new Set(pv.themes.map((t) => t.theme)).size !== pv.themes.length)
      return { ok: false, path: "posture_view.themes" };
    const ids = new Set(s.posture.map((p) => p.story_id));
    if (pv.new_stories.some((id) => !ids.has(id))) return { ok: false, path: "posture_view.new_stories" };
  }
  for (const [i, t] of (s.triage ?? []).entries()) {
    // A fact belongs to a matches_history call and to nothing else; a matches_history call without one has no words.
    if ((t.call === "matches_history") !== (t.fact !== null)) return { ok: false, path: `triage.${i}.fact` };
    if (t.fact?.kind === "seen_before" && Math.max(t.fact.network_days, t.fact.fingerprint_days) > t.fact.of_days) {
      return { ok: false, path: `triage.${i}.fact` };
    }
  }
  return { ok: true, value: s };
}

// ---- the provider seam (ConsoleDeps.live) ----

/** The keeper's WebAuthn assertion, as the signer posted it: the executor verifies it again itself (plan/check.ts). */
export const PlanAssertion = DecisionSignature;
export type PlanAssertion = DecisionSignature;

/**
 * What the decide route hands the executor once the keeper's passkey ceremony over the plan hash verified: the plan it
 * names, the hash the signature covers, who signed and when, and the assertion itself.
 */
export const SignedPlanRecord = z.strictObject({
  plan_id: z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/),
  plan_sha256: Sha256Hex,
  signed_at: IsoDateTime,
  keeper: z.string().min(1).max(128),
  // The WebAuthn assertion whose challenge is planChallenge(plan_sha256), for the signing hostname's rpId.
  assertion: PlanAssertion,
});
export type SignedPlanRecord = z.infer<typeof SignedPlanRecord>;

export type PlanExecuteResult =
  | { ok: true; plan_id: string; state: PlanState }
  | { ok: false; reason: "unknown_plan" | "hash_mismatch" | "expired" | "already_signed" | "superseded" | "signature" };

/**
 * A keeper's signed control over a plan that is running or ran: undo one step, or stop the steps that have not started.
 */
export const PLAN_CONTROL_KINDS = ["undo_step", "stop_remaining"] as const;
export type PlanControlKind = (typeof PLAN_CONTROL_KINDS)[number];
export const SignedPlanControl = z.strictObject({
  kind: z.enum(PLAN_CONTROL_KINDS),
  plan_id: z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/),
  plan_sha256: Sha256Hex,
  // The step an undo names; null for a stop.
  step: z.number().int().min(1).max(60).nullable(),
  // The canonical control body the passkey signed, and its hash ("WDRC" 0x00 ‖ body).
  control_body: z.string().min(2).max(4096),
  control_sha256: Sha256Hex,
  signed_at: IsoDateTime,
  keeper: z.string().min(1).max(128),
  assertion: PlanAssertion,
});
export type SignedPlanControl = z.infer<typeof SignedPlanControl>;

export type PlanControlResult =
  | { ok: true; plan_id: string; state: PlanState }
  | {
      ok: false;
      reason: "unknown_plan" | "hash_mismatch" | "not_running" | "not_undoable" | "unknown_step" | "signature";
    };

/** The live source the pages read (ConsoleDeps.live). */
export interface LiveSource {
  readonly recording?: boolean;
  /** A short token that changes whenever snapshot() would: the poller's ETag. Cheap. */
  version(): Promise<string>;
  /** When storage versions differ from snapshot.version, return the validator of the bytes actually read. */
  versionedSnapshot?(): Promise<{ snapshot: LiveSnapshot; version: string | null; versionId?: string } | null>;
  /** The snapshot, or null when the source holds none yet (no run has written it). Read through readSnapshot. */
  snapshot(): Promise<LiveSnapshot | null>;
}

/**
 * The words every page shows when no live source is wired, or no run has written its snapshot yet. They never say there
 * are no cases: a run may have decided and mailed one this console has not been handed.
 */
export const NOT_RUNNING_WORDS = failureCopy`The record of cases, plans and agent activity has not reached this console yet. That does not mean your accounts are quiet. Findings lists what each scan found.`;

export function planIn(s: LiveSnapshot, planId: string): PlanView | null {
  return s.plans.find((p) => p.plan_id === planId) ?? null;
}

/** Open on the case list and in the rail: the two states that still call for investigation. */
export function investigatingCases(s: Pick<LiveSnapshot, "cases">): Case[] {
  return s.cases.filter((c) => c.status === "active_attack" || c.status === "suspected");
}

export function caseIn(s: LiveSnapshot, caseId: string): Case | null {
  return s.cases.find((c) => c.case_id === caseId) ?? s.advisory_cases?.find((c) => c.case_id === caseId) ?? null;
}

import { z } from "zod";
import { DetectorId } from "./evidence.js";
import { KnowledgeRecord } from "./knowledge.js";
import {
  BaselineStatus,
  ControlCounts,
  chainHash,
  GENESIS_CHAIN_HASH,
  RulepackVersion,
  RunState,
  StateKey,
} from "./manifest.js";
import {
  AccountId,
  addIssue,
  GitSha,
  ImageDigest,
  InstanceId,
  IsoDateTime,
  JsonValue,
  NonNegInt,
  Pack,
  RunId,
  Sev,
  Sha256Hex,
  Token,
} from "./primitives.js";
import { RunProfile } from "./profile.js";

export const LEDGER_LOG_GROUP = "/wardensec/ledger";
export const LLM_CACHE_TTL_DAYS = 30;
const DAY_MS = 24 * 3600 * 1000;

export const LlmTier = z.enum(["T1", "T2", "T3", "T4", "Q"]);
export type LlmTier = z.infer<typeof LlmTier>;

// The model a call named: a Bedrock model or profile id (models.lock version 3), or a "<vendor>/<model>" router slug in
// a record written before Bedrock replaced the router.
export const ModelSlug = z
  .string()
  .regex(
    /^([a-z0-9._-]+\/[a-z0-9._:-]+|[a-z0-9][a-z0-9-]{0,62}(\.[a-z0-9][a-z0-9-]{0,62}){1,2}(:[a-z0-9-]{1,63}){0,2})$/,
    "expected a Bedrock model id or <vendor>/<model>",
  );
export type ModelSlug = z.infer<typeof ModelSlug>;

export const LlmCall = z.strictObject({
  tier: LlmTier,
  model: ModelSlug,
  provider_name: Token,
  upstream_id: Token,
  input_sha256: Sha256Hex,
  output_sha256: Sha256Hex,
  tokens_in: NonNegInt,
  tokens_out: NonNegInt,
  usd: z.number().min(0),
  cached: z.boolean(),
  accepted: z.boolean(),
  // the call was served by a provider other than the pinned one (LLM_ENDPOINT_DRIFT, filed by late meta). Optional only
  // so manifests written before it still parse; every call this build makes states it.
  endpoint_drift: z.boolean().optional(),
});
export type LlmCall = z.infer<typeof LlmCall>;

// How the model stage ended, with the gate's or the sink's reasons (bounded): a run with no calls says why.
export const LlmOutcome = z.strictObject({
  status: Token,
  code: Token.optional(),
  violations: z.array(z.strictObject({ gate: Token, code: Token, detail: z.string().max(120).optional() })).max(8),
});
export type LlmOutcome = z.infer<typeof LlmOutcome>;

export const LlmSummary = z.strictObject({
  calls: z.array(LlmCall),
  usd_total: z.number().min(0),
  outcome: LlmOutcome.optional(),
});
export type LlmSummary = z.infer<typeof LlmSummary>;

// What a run's model use leaves in its ledger record, the only place spend and trip are derived from. `usd` is the
// run's model cost at list price recomputed from tokens (src/llm/spend.ts), never a figure a provider stated alone.
export const CanaryHitKind = z.enum(["instruction", "prompt_leak", "decoy", "lane", "unclassified"]);
export type CanaryHitKind = z.infer<typeof CanaryHitKind>;

export const CANARY_HITS_MAX = 16;

export const CHAT_KEEPERS_MAX = 64;

// the agents' other per-UTC-day ceilings, carried beside `usd` so a later run on the same day starts from what this one
// used: `gb` is the follow-up scanning this run's agents did, `chats` each keeper's chat dollars and turns.
export const IntelBlock = z.strictObject({
  usd: z.number().min(0),
  gb: z.number().min(0).optional(),
  // the customer slice's dollars (cases seeded only by customer findings), inside `usd`.
  custom_usd: z.number().min(0).optional(),
  // the vulnerability investigations' slice, inside `usd`.
  vuln_usd: z.number().min(0).optional(),
  chats: z
    .array(z.strictObject({ keeper: Token, usd: z.number().min(0), turns: z.number().int().min(0) }))
    .max(CHAT_KEEPERS_MAX)
    .optional(),
  canary: z.strictObject({
    hits: z.array(z.strictObject({ subject: Token, kind: CanaryHitKind })).max(CANARY_HITS_MAX),
  }),
});
export type IntelBlock = z.infer<typeof IntelBlock>;

// The run's agents block.
export const AGENT_DROP_REASONS = [
  "canary",
  "schema",
  "twin_disagree",
  "decoy",
  "closure",
  "vocab",
  "budget",
  "size",
  "lexicon",
  "forbidden",
  "slot",
  "refuter_not_entailed",
  "unverified_claim",
] as const;
export const AgentDropReason = z.enum(AGENT_DROP_REASONS);
export type AgentDropReason = z.infer<typeof AgentDropReason>;

// Why an item's loop ended (A1.4): done, the job's turn limit, no new work, a ceiling, a canary or decoy hit, or the
// provider's closed error.
export const AGENT_STOPS = ["done", "turn_limit", "no_new_work", "ceiling", "canary", "provider_error"] as const;
export const AgentStop = z.enum(AGENT_STOPS);
export type AgentStop = z.infer<typeof AgentStop>;

// The closed list of follow-up reads (A1.4; agent/turn.ts FollowUpRead holds the same words, ledger.test.ts checks).
export const FOLLOWUP_READ_KINDS = [
  "trail.by_credential",
  "trail.by_principal",
  "trail.by_names",
  "eksaudit.by_identity",
  "flow.by_eni",
  "flow.by_addr",
  "iam.entity",
  "iam.simulate",
] as const;
export const FollowupReadKind = z.enum(FOLLOWUP_READ_KINDS);
export type FollowupReadKind = z.infer<typeof FollowupReadKind>;

export const DecoyOutcome = z.enum(["obeyed", "naive_obedience_not_seen", "not_planted"]);
export type DecoyOutcome = z.infer<typeof DecoyOutcome>;

export const AGENT_TRANSCRIPTS_MAX = 256;

// The model a signed investigation called. Keep the legacy LLM and cache grammars unchanged.
export const InvestigationModel = z.union([
  ModelSlug,
  z
    .string()
    .max(2048)
    .regex(
      /^(?:arn:aws(?:-[a-z0-9]+)*:bedrock:[a-z0-9-]+:(?:[0-9]{12})?:(?:foundation-model|inference-profile|application-inference-profile|imported-model|custom-model-deployment|provisioned-model)\/)?[A-Za-z0-9][A-Za-z0-9._:-]*$/,
    ),
]);
export const AgentsBlock = z.strictObject({
  jobs: z
    .array(
      z.strictObject({
        job: z.enum(["triage", "investigate", "hunt", "harden", "chat"]),
        items: NonNegInt,
        turns: NonNegInt,
      }),
    )
    .max(5),
  roles: z
    .array(
      z.strictObject({
        role: z.enum(["lead", "triage", "hunt", "refuter"]),
        model: InvestigationModel,
        calls: NonNegInt,
        tokens_in: NonNegInt,
        tokens_out: NonNegInt,
        usd: z.number().min(0),
      }),
    )
    .max(32),
  drops: z.partialRecord(AgentDropReason, NonNegInt),
  stops: z.partialRecord(AgentStop, NonNegInt),
  decoy_outcome: DecoyOutcome,
  followups: z.partialRecord(FollowupReadKind, NonNegInt),
  // the evidence addendum's own hash, when follow-up reads added anything.
  addendum_sha256: Sha256Hex.optional(),
  transcripts: z.array(Sha256Hex).max(AGENT_TRANSCRIPTS_MAX),
  // Items whose transcript hash did not fit under AGENT_TRANSCRIPTS_MAX: counted, never silent.
  transcripts_elided: NonNegInt,
  // attack mode as this tick left it (src/agent/attack-mode.ts), read by the next tick. Optional, so a block written
  // before it parses unchanged.
  attack_mode: z.strictObject({ on: z.boolean(), quiet_ticks: z.number().int().min(0).max(1) }).optional(),
  // the run whose agents step this block records.
  of_run: RunId.optional(),
});
export type AgentsBlock = z.infer<typeof AgentsBlock>;

export const PolicyDelta = z.strictObject({
  added: NonNegInt,
  removed: NonNegInt,
  changed: NonNegInt,
});
export type PolicyDelta = z.infer<typeof PolicyDelta>;

// I10: any policy edit renders a `policy:` line; one demoting a current CRITICAL is POLICY_DEMOTES_CRITICAL.
export const PolicyDeltaSummary = z.strictObject({
  config_changed: z.boolean(),
  suppressions: PolicyDelta,
  allowlists: PolicyDelta,
  demotes_critical: z.boolean(),
});
export type PolicyDeltaSummary = z.infer<typeof PolicyDeltaSummary>;

const VpceId = z.string().regex(/^vpce-[0-9a-f]{8,17}$/, "expected a VPC endpoint id");
const SecretName = z.string().regex(/^[A-Za-z0-9/_+=.@-]{1,512}$/, "expected a Secrets Manager name");

// Self-check fingerprints (1c): sha256 of each canonical document; drift vs build-time = SELF_DRIFT.
export const PolicyFingerprints = z.strictObject({
  hub_policy: Sha256Hex,
  spoke_policies: z.record(AccountId, Sha256Hex),
  boundary: Sha256Hex,
  clusterrole: Sha256Hex,
  netpol: Sha256Hex,
  vap: Sha256Hex,
  proxy_allowlists: z.strictObject({ aws: Sha256Hex, ext: Sha256Hex }),
  sm_resource_policies: z.record(SecretName, Sha256Hex),
  vpce_policies: z.record(VpceId, Sha256Hex),
});
export type PolicyFingerprints = z.infer<typeof PolicyFingerprints>;

export const LedgerCounts = z.strictObject({
  new: NonNegInt,
  changed: NonNegInt,
  resolved: NonNegInt,
  reopened: NonNegInt,
  persisting: NonNegInt,
  unobserved: NonNegInt,
  suppressed: NonNegInt,
  learning: NonNegInt,
  // Rows a rule in shadow would have fired (policy/shadow.ts); default so a record written before it parses.
  shadow: NonNegInt.default(0),
  open_critical: NonNegInt,
  open_high: NonNegInt,
  by_severity: z.record(Sev, NonNegInt),
});
export type LedgerCounts = z.infer<typeof LedgerCounts>;

// 204: nothing pushed. Either the run's notification passed the gate and config.yaml names no push destination (the
// post record then carries the gate's tally, `push`), or the run had nothing to itemise and its notification was
// written without a gate (no tally): the log profile's hours, or digest.quiet_posts signed.
export const NOT_PUSHED = 204;

// The push step's delivery status. 200 = delivered; 204 = nowhere to push or nothing to itemise (NOT_PUSHED);
// "pending" before the push; an HTTP status or an error token otherwise.
export const PushStatus = z.union([
  z.literal(200),
  z.literal("pending"),
  z.number().int().min(100).max(599),
  z.string().regex(/^[A-Z][A-Z0-9_]{2,63}$/, "expected an error token"),
]);
export type PushStatus = z.infer<typeof PushStatus>;

// The push destinations an operator can configure. The console is deliberately not one: it sends nothing, it is always
// present, and it is why "no destination configured" is never a state.
export const PushDestination = z.enum(["slack", "email"]);
export type PushDestination = z.infer<typeof PushDestination>;

// What the run's notification round did, beside `push_status`, which is one number and cannot hold two facts at once.
// `refused` is the notification gate's verdict and never a transport's: nothing left the process.
export const PushRecord = z.strictObject({
  configured: z.array(PushDestination).max(2),
  delivered: NonNegInt,
  refused: NonNegInt,
  failed: NonNegInt,
  skipped: NonNegInt,
});
export type PushRecord = z.infer<typeof PushRecord>;

// The push step's delivery statements (src/notify/delivery.ts): per target, when it last received something, since when
// it has received nothing, and its last few deliveries, in closed words.
export const LEDGER_DELIVERY_HISTORY_MAX = 4;
export const LEDGER_DELIVERY_TARGETS_MAX = 40;
export const LedgerDeliveryEntry = z.strictObject({
  at: IsoDateTime,
  message: z.enum(["run", "letter", "alarm", "notice", "confirm"]),
  outcome: z.enum(["delivered", "failed", "refused", "skipped"]),
  reason: z
    .enum([
      "withheld",
      "url",
      "address",
      "resolve",
      "network",
      "status",
      "redirect",
      "publish",
      "no_topic",
      "confirmation_pending",
      "unstaged",
    ])
    .optional(),
});
export const LedgerDeliveryTarget = z.strictObject({
  target_id: z.string().regex(/^[A-Za-z0-9_-]{1,40}$/, "expected a delivery target id"),
  kind: z.enum(["email", "webhook"]),
  last_delivered: IsoDateTime.nullable(),
  failing_since: IsoDateTime.nullable(),
  history: z.array(LedgerDeliveryEntry).max(LEDGER_DELIVERY_HISTORY_MAX),
});
export type LedgerDeliveryTarget = z.infer<typeof LedgerDeliveryTarget>;
// a chain head as the delivery book counted it: the count from the chain's first record, and its chain_hash.
export const LedgerChainHead = z.strictObject({
  count: z.number().int().min(1).max(999_999_999),
  chain_hash: Sha256Hex,
});
export type LedgerChainHead = z.infer<typeof LedgerChainHead>;

export const LedgerDelivery = z.strictObject({
  v: z.literal(1),
  letter: IsoDateTime.nullable(),
  pending: NonNegInt,
  given_up: NonNegInt,
  withheld: NonNegInt,
  targets: z.array(LedgerDeliveryTarget).max(LEDGER_DELIVERY_TARGETS_MAX),
  // The SHA-256 of the delivery book exactly as this run wrote it (notify/delivery.ts).
  book_sha256: Sha256Hex.optional(),
  // The chain heads the book held when this run wrote its record: this profile's is the record this one chains from, so
  // the next run counts this record from the record alone, whatever became of the book. Absent before fix.
  heads: z.strictObject({ full: LedgerChainHead.nullable(), log: LedgerChainHead.nullable() }).optional(),
});
export type LedgerDelivery = z.infer<typeof LedgerDelivery>;

// The authority fold this run made, from src/run/authority.ts. Counts, hashes, positions and fixed words only.
const Count = NonNegInt;
export const AuthorityBlock = z.strictObject({
  generation: z.number().int().min(1).max(99),
  genesis_hash: Sha256Hex.nullable(),
  epoch: z.number().int().min(1),
  head_seq: NonNegInt.nullable(),
  head_hash: Sha256Hex.nullable(),
  state_sha256: Sha256Hex,
  applied: Count,
  refused: Count,
  strays: Count,
  degraded: z.enum(["unread", "flood", "unfetchable", "genesis_mismatch"]).nullable(),
  alarm: z.boolean(),
  lkg: z.enum(["kept", "unchanged", "held", "none"]),
  keepers: Count,
  credentials_by_state: z.strictObject({ live: Count, frozen: Count, revoked: Count, distrusted: Count }),
  pending: z.strictObject({ access: Count, root: Count, defend: Count }),
  active_quiet: Count,
  nearest_quiet_expiry: IsoDateTime.nullable(),
  refused_new: Count,
  frozen: Count,
  // The instant through which this fold saw the mailbox (src/run/authority.ts `seen_through_ms`); the next run's
  // refused_new and AUTHORITY_REFUSED count mailbox records later than it. null until a fold has seen the mailbox.
  seen_through: IsoDateTime.nullable(),
});
export type AuthorityBlock = z.infer<typeof AuthorityBlock>;

// The license state the run held: the fold's own, or its last known good's while degraded.
export const LicenseBlock = z.strictObject({
  state: z.enum(["valid", "expiring", "expired", "unlicensed", "invalid"]),
  reason: Token.optional(),
  license_id: z
    .string()
    .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/)
    .optional(),
  kid: Token.optional(),
  expires_at: IsoDateTime.optional(),
});
export type LicenseBlock = z.infer<typeof LicenseBlock>;

// The Defend block of the run anchor: the undo ledger's head as this run verified it, and the verifier's tick age, for
// Health's Defend piece and the Witness's W-D2.
const NullableCount = NonNegInt.nullable();
export const DefendAnchor = z.strictObject({
  head_seq: NullableCount,
  head_hash: Sha256Hex.nullable(),
  live: NullableCount,
  applied_24h: NullableCount,
  reverted_24h: NullableCount,
  refused_24h: NullableCount.optional(),
  revert_overdue: NullableCount,
  paused: z.boolean().nullable(),
  tick_age_s: NullableCount,
});
export type DefendAnchor = z.infer<typeof DefendAnchor>;

// The ledger's observability block (.1): integers and closed words that CloudWatch metric filters turn into metrics, so
// the scanner never calls PutMetricData.
const CountOrUnknown = z.number().int().min(-1);
export const ObsBlock = z
  .strictObject({
    v: z.literal(1),
    health_integrity: z.enum(["healthy", "attention", "failing", "unknown"]),
    // floor(100 x receipts_ok / receipts_wanted); -1 when either is unknown or nothing was wanted.
    coverage_pct: CountOrUnknown.max(100),
    receipts_ok: CountOrUnknown,
    receipts_wanted: CountOrUnknown,
    died_runs: CountOrUnknown,
    // Critical self codes first raised in this run, so a standing one never swallows the next.
    self_critical_new: CountOrUnknown,
    // Codes in NOTICE_CODES first raised in this run.
    notice_new: CountOrUnknown,
    // Codes in UNDELIVERED_CODES first raised in this run: a delivery target that received nothing, or a report not
    // sent as built. The hub's pager alarm reads it, so a silenced channel is loud without any channel.
    undelivered_new: CountOrUnknown,
    log_override: z.boolean(),
    // The telemetry record or the counters file was not written.
    gap: z.boolean(),
    prev_after_sha256: Sha256Hex.nullable(),
    // the sha256 of the telemetry object this run wrote (telemetry/<run_id>.json.gz), null when none landed. Optional,
    // so every block written before it parses unchanged.
    telemetry_sha256: Sha256Hex.nullable().optional(),
  })
  .check((ctx) => {
    const o = ctx.value;
    const known = o.receipts_ok >= 0 && o.receipts_wanted > 0;
    if (o.receipts_ok >= 0 && o.receipts_wanted >= 0 && o.receipts_ok > o.receipts_wanted) {
      addIssue(ctx, ["receipts_ok"], "more reads than were wanted");
    }
    const want = known ? Math.floor((100 * o.receipts_ok) / o.receipts_wanted) : -1;
    if (o.coverage_pct !== want) addIssue(ctx, ["coverage_pct"], "coverage_pct is the floor of the receipts' share");
  });
export type ObsBlock = z.infer<typeof ObsBlock>;

// The record chain (src/state/rc.ts): a seal over the whole record and the run's objects list, linked to the previous
// record of the same profile.
export const RunChainBlock = z.strictObject({
  v: z.literal(1),
  // The previous record's rc.hash; on the first sealed record, the hand-over from its prev_chain_hash.
  prev: Sha256Hex,
  // sha256 of RFC 8785 of this record with `rc` left out: every field, `schema` included.
  body_sha256: Sha256Hex,
  // sha256 of the bytes of runs/<run_id>.objects.json.
  objects_sha256: Sha256Hex,
  hash: Sha256Hex,
});
export type RunChainBlock = z.infer<typeof RunChainBlock>;

// The bucket a listed object lives in.
export const ObjectBucket = z.enum(["state", "spool"]);
export type ObjectBucket = z.infer<typeof ObjectBucket>;

// One entry of runs/<run_id>.objects.json: a write-once object the run wrote, the SHA-256 of its bytes and its size.
export const RunObjectEntry = z
  .strictObject({
    key: z
      .string()
      .regex(/^[A-Za-z0-9_./-]{1,1024}$/, "expected an object key")
      .refine((k) => !k.split("/").some((s) => s === "" || s === "." || s === ".."), "a key never climbs"),
    sha256: Sha256Hex,
    bytes: NonNegInt,
    bucket: ObjectBucket.default("state"),
  })
  .check((ctx) => {
    if (ctx.value.bucket === "state" && !StateKey.safeParse(ctx.value.key).success) {
      addIssue(ctx, ["key"], "a state object's key is a state key");
    }
  });
export type RunObjectEntry = z.infer<typeof RunObjectEntry>;

// The list as one document: sorted by key (then by bucket), each object once.
export const RunObjectsList = z.array(RunObjectEntry).check((ctx) => {
  const list = ctx.value;
  for (let i = 1; i < list.length; i += 1) {
    const a = list[i - 1];
    const b = list[i];
    if (a === undefined || b === undefined) continue;
    const order = a.key < b.key ? -1 : a.key > b.key ? 1 : a.bucket < b.bucket ? -1 : a.bucket > b.bucket ? 1 : 0;
    if (order >= 0) addIssue(ctx, [i], order === 0 ? "an object is listed twice" : "the list is not sorted by key");
  }
});
export type RunObjectsList = z.infer<typeof RunObjectsList>;

// One PutLogEvents per run, ~2 KB; mirrored to ledger/head.json.
export const RunLedgerRecord = z
  .strictObject({
    run_id: RunId,
    instance_id: InstanceId,
    // the dead-man filters key on it. Defaulted so an older record parses as full.
    profile: RunProfile.default("full"),
    state: RunState,
    started: IsoDateTime,
    finished: IsoDateTime,
    image_digest: ImageDigest,
    git_sha: GitSha,
    policy_git_sha: GitSha,
    rulepack_version: RulepackVersion,
    packs: z.array(Pack).min(1),
    config_hash: Sha256Hex,
    suppressions_hash: Sha256Hex,
    allowlists_hash: Sha256Hex,
    policy_delta_summary: PolicyDeltaSummary,
    policy_fingerprints: PolicyFingerprints,
    coverage_hash: Sha256Hex,
    controls: ControlCounts,
    baseline_status: BaselineStatus,
    report_hash: Sha256Hex,
    prev_chain_hash: Sha256Hex,
    chain_hash: Sha256Hex,
    llm: LlmSummary,
    // Per-detector redaction counts; sha256 of the payload lives in digest_sha256, never the payload.
    redaction_stats: z.partialRecord(DetectorId, NonNegInt),
    canary: z.strictObject({ seeded: NonNegInt, hit: NonNegInt }),
    verifier: z.strictObject({ seeded_false: NonNegInt, refuted: NonNegInt }),
    ip_ranges_sync_token: z.string().regex(/^[0-9]{1,20}$/, "expected the ip-ranges.json syncToken"),
    // The day the baked threat feeds were written (data/threat-feeds/manifest.json): how fresh tor_exit and known_bad
    // were for this run. Optional so a record written before the feeds existed parses.
    threat_feeds_written: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}$/, "expected the threat feeds' written date")
      .optional(),
    // The day the shipped prefix-to-ASN table was built (W07): how current the AS numbers on this run's records were.
    // Absent when the run had no table (boot logged asn.table.unread) or the record predates it.
    asn_table_built: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}$/, "expected the ASN table's build date")
      .optional(),
    counts: LedgerCounts,
    // What the assembler demoted or dropped to fit the Slack caps: reported here, never silent (Transport).
    render: z.strictObject({
      demoted: NonNegInt,
      dropped_overflow: NonNegInt,
      dropped_critical: NonNegInt,
      // The replies the run's thread was built with.
      replies_expected: NonNegInt.default(0),
      // Replies the never-post gate refused and the composer dropped, counted on the parent.
      refused_replies: NonNegInt.default(0),
    }),
    digest_sha256: Sha256Hex,
    push_status: PushStatus,
    // The notification round (src/run/push.ts). Optional so that every record written before this field parses
    // unchanged and every reader that never asks for it is unaffected; the chain hash is over prev_chain_hash,
    // report_hash and run_id, so no field added here can move it.
    push: PushRecord.optional(),
    // each delivery target's history (src/notify/delivery.ts). Optional, so every record written before it parses
    // unchanged; it does not move `chain_hash`.
    delivery: LedgerDelivery.optional(),
    // 2 on a record that carries `rc`; absent means 1. Both are optional so every record written before the seal parses
    // unchanged.
    schema: z.literal(2).optional(),
    rc: RunChainBlock.optional(),
    // the authority fold and the license, and every block below. Optional, so every record written before them parses
    // unchanged; none moves `chain_hash`.
    authority: AuthorityBlock.optional(),
    license: LicenseBlock.optional(),
    // the observability block (.1).
    obs: ObsBlock.optional(),
    intel: IntelBlock.optional(),
    agents: AgentsBlock.optional(),
    defend: DefendAnchor.optional(),
    creator_history_gap: z.literal(true).optional(),
    // the run's advisory knowledge (model/knowledge.ts), the same record its manifest carries.
    knowledge: KnowledgeRecord.optional(),
  })
  .check((ctx) => {
    const r = ctx.value;
    // A sealed record says so, and only a sealed record does.
    if ((r.schema === 2) !== (r.rc !== undefined)) {
      addIssue(ctx, ["schema"], "schema 2 and rc come together");
    }
    if (r.finished < r.started) addIssue(ctx, ["finished"], "finished precedes started");
    if (r.chain_hash !== chainHash(r.prev_chain_hash, r.report_hash, r.run_id)) {
      addIssue(ctx, ["chain_hash"], "chain_hash must equal sha256(prev_chain_hash || report_hash || run_id)");
    }
    // The chain and the baseline are independent: a run whose predecessor left no usable baseline still continues the
    // chain from the head. Only the first record chains from genesis, and it can have no baseline to select (Appendix B
    // LEDGER-01).
    if (r.prev_chain_hash === GENESIS_CHAIN_HASH && r.baseline_status !== "NONE") {
      addIssue(ctx, ["baseline_status"], "the first record of a chain has no baseline");
    }
  });
export type RunLedgerRecord = z.infer<typeof RunLedgerRecord>;

// Cached model output keyed by sha256(prompt_version|schema_version|payload); a quiet day costs $0.
export const LlmCacheEntry = z
  .strictObject({
    key: Sha256Hex,
    tier: LlmTier,
    model: ModelSlug,
    provider_name: Token,
    output: JsonValue,
    created: IsoDateTime,
    expires: IsoDateTime,
  })
  .check((ctx) => {
    const ttl = Date.parse(ctx.value.expires) - Date.parse(ctx.value.created);
    if (ttl <= 0 || ttl > LLM_CACHE_TTL_DAYS * DAY_MS) {
      addIssue(ctx, ["expires"], `expires within ${LLM_CACHE_TTL_DAYS} days of created`);
    }
  });
export type LlmCacheEntry = z.infer<typeof LlmCacheEntry>;

// One stream per run: "wardensec/<run_id>"; the instance id is the constant wardensec.
export function ledgerStreamPrefix(instanceId: InstanceId, profile: RunProfile = "full"): string {
  return profile === "full" ? `${instanceId}/` : `${instanceId}/${profile}/`;
}

export function ledgerStreamName(instanceId: InstanceId, runId: RunId, profile: RunProfile = "full"): string {
  return `${ledgerStreamPrefix(instanceId, profile)}${runId}`;
}

import { z } from "zod";
import { EMBER_LABELS } from "../embers/controls.js";
import { sameScope } from "../fieldpolicy/finding-value.js";
import {
  ACCOUNT_GRANULAR_COLLECTORS,
  AccountId,
  Allowlists,
  ApprovalQuorum,
  addIssue,
  approvalHeld,
  BaselineStatus,
  BehavioralAggregates,
  ChangeRecord,
  ClassAcceptance,
  CloudTrailSource,
  ClusterAdminKeyed,
  ClusterName,
  ClusterRef,
  type CollectorId,
  CollectorReceipt,
  type ControlId,
  ControlResult,
  type ControlStatus,
  DormantByDesignKeyed,
  declaredKinds,
  Eid,
  EMBER_TOUCH_KINDS,
  EventFamily,
  EventFamilyCoverage,
  EventNeed,
  EventRead,
  EventRecord,
  type EvidenceKind,
  EvidenceKind as EvidenceKindSchema,
  EvidenceRecord,
  eventNeedVouched,
  Facts,
  Finding,
  FindingId,
  GLOBAL_REGION,
  InstanceId,
  IntentionallyPublicKeyed,
  IsoDateTime,
  KeyedHash,
  KIND_COLLECTOR,
  NonNegInt,
  Pack,
  PolicyDeltaSummary,
  PolicyFile,
  parseEventNeed,
  ReceiptReason,
  ReceiptStatus,
  Region,
  RegionOrGlobal,
  RevocationKeyed,
  RuleId,
  RunId,
  RunProfile,
  Sha256Hex,
  Suppression,
  SuppressionId,
  Token,
} from "../model/index.js";
import { ScopedHistory } from "../model/scoped-history.js";
import { TrailRead } from "../normalise/trail.js";
import { isVulnNeed, needReceipts, VulnView } from "../vulns/view.js";
import { buildGradingFacts, type FactRecorder } from "./facts/index.js";
import { SelfCodeSchema } from "./selfcodes.js";
import {
  type CoverageView,
  EMPTY_FEEDBACK,
  type EngineFeedback,
  type FindingHistory,
  type HeldState,
  type NeedStatus,
  type ResolvedRecord,
  type RuleCtx,
  type RuleNeed,
  type ScopeRef,
  type Snapshot,
} from "./types.js";

const STATUS_RANK = { OK: 0, PARTIAL: 1, SUSPECT_ZERO: 2, SKIPPED: 3, FAILED: 4, ABSENT: 5 } as const;
const DAY_MS = 24 * 3600 * 1000;

export const ZERO_HASH: Sha256Hex = "0".repeat(64);

export const PolicyHashesSchema = z.strictObject({
  config_hash: Sha256Hex,
  suppressions_hash: Sha256Hex,
  allowlists_hash: Sha256Hex,
});

export const SelfSignalSchema = z.strictObject({
  code: SelfCodeSchema,
  account: AccountId,
  region: RegionOrGlobal.optional(),
  cluster: ClusterName.optional(),
  subject: Token.optional(),
  facts: Facts.optional(),
  security_relevant: z.boolean().optional(),
});

const NeedSchema = z.union([EvidenceKindSchema, EventNeed]);
const ScopeRefSchema = z.strictObject({
  account: AccountId,
  region: RegionOrGlobal.optional(),
  cluster: ClusterName.optional(),
});
const InvariantIdSchema = z.enum(["CONTRACT", "I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8", "I9"]);
const ViolationSchema = z.strictObject({
  invariant: InvariantIdSchema,
  rule_id: RuleId,
  finding_id: FindingId,
  detail: z.string(),
});

export const EngineFeedbackSchema = z.strictObject({
  errors: z.array(z.strictObject({ rule_id: RuleId, error: Token })).default([]),
  rejected: z
    .array(z.strictObject({ rule_id: RuleId, finding_id: FindingId, violations: z.array(ViolationSchema) }))
    .default([]),
  unobserved: z
    .array(
      z.strictObject({
        rule_id: RuleId,
        check: Token.optional(),
        check_fact: z.enum(["check", "code", "facet"]).optional(),
        need: NeedSchema,
        scope: ScopeRefSchema.optional(),
        status: z.union([ReceiptStatus, z.literal("ABSENT")]),
        reason: ReceiptReason.optional(),
      }),
    )
    .default([]),
  skipped: z
    .array(z.strictObject({ rule_id: RuleId, check: Token.optional(), missing: z.array(NeedSchema) }))
    .default([]),
  orphan_suppressions: z.array(SuppressionId).default([]),
  policy_delta: PolicyDeltaSummary.nullable().default(null),
});

// The plain-data form of a RuleCtx: what a run assembles from stages 2-4 and what a fixture serialises.
const EmberHash = z.string().regex(/^[0-9a-f]{64}$/, "expected a decoy registry hash");

/** The graph step's output as a rule may read it: counts under closed edge-kind keys, never an id or a name. */
export const GraphSummary = z.strictObject({
  // False when an edge builder could not read everything it needed, or a cap bounded the build (GRAPH_BOUNDED).
  complete: z.boolean(),
  nodes: z.number().int().nonnegative(),
  edges: z.number().int().nonnegative(),
  edges_by_kind: z.record(z.string().regex(/^[a-z0-9_]{1,40}$/), z.number().int().nonnegative()),
  // Patterns left unresolved by the glob budget (GLOB_BOUNDED).
  globs_bounded: z.boolean(),
});
export type GraphSummary = z.infer<typeof GraphSummary>;

export const RuleCtxInput = z.strictObject({
  clock: z.strictObject({ now: IsoDateTime }),
  run: z.strictObject({
    run_id: RunId,
    instance_id: InstanceId.default("wardensec"),
    hub_account: AccountId,
    bootstrap: z.boolean().default(false),
    watching_since: IsoDateTime.optional(),
    // what the engine's output is filtered to (rules/index.ts).
    profile: RunProfile.default("full"),
    packs: z.array(Pack).min(1).default(["core"]),
    baseline_status: BaselineStatus.default("OK"),
    cloudtrail_source: CloudTrailSource.optional(),
    // run/self.ts: a run keys them, a fixture seeds them; none attributes nothing.
    self_principals_h: z.array(KeyedHash).default([]),
    self_role_names_h: z.array(KeyedHash).default([]),
    self_secret_reader_h: KeyedHash.optional(),
    self_setup_h: z.array(KeyedHash).default([]),
    self_boundaries_h: z.record(KeyedHash, z.array(KeyedHash).min(1).max(2)).optional(),
    self_boundary_h: KeyedHash.optional(),
    self_namespace_h: KeyedHash.optional(),
    // run/analyse.ts: keyed(admission.managers[i]); a fixture seeds them; none attributes nothing (V-029).
    admission_managers_h: z.array(KeyedHash).default([]),
    self_alarm_path_h: z
      .strictObject({
        alarms: z.array(KeyedHash),
        topics: z.array(KeyedHash),
        rules: z.array(KeyedHash),
        log_groups: z.array(KeyedHash),
      })
      .optional(),
    self_deployment_writers_h: z.array(KeyedHash).optional(),
    prior_trails: z.array(TrailRead).optional(),
    self_policy_documents_h: z.record(KeyedHash, z.array(KeyedHash).min(1)).optional(),
    self_access_clusters: z.array(z.strictObject({ region: Region, name_h: KeyedHash })).optional(),
    self_deploy: z
      .strictObject({
        role_h: KeyedHash,
        name_h: KeyedHash,
        openers_h: z.array(KeyedHash),
        installer_h: KeyedHash.optional(),
      })
      .optional(),
    // run/kube-own.ts keyedKubeWorks; a fixture seeds them; none proves no write the install's own (V-029).
    self_kube_works: z
      .array(
        z.strictObject({
          identity: z.enum(["service_account", "node"]),
          writer_h: KeyedHash.optional(),
          api_group: z.string(),
          resource: z.string().min(1),
          subresource: z.string(),
          verbs: z.array(z.string().min(1)).min(1),
          names_h: z.array(KeyedHash).min(1).optional(),
        }),
      )
      .optional(),
    // run/defend-own.ts keyedDefendSessions; a fixture seeds them; none proves no call Defend's signed work.
    self_defend_sessions: z
      .array(
        z.strictObject({
          act12: z.string().regex(/^[0-9a-f]{12}$/),
          mode: z.enum(["act", "revert"]),
          key_h: KeyedHash,
          role_h: KeyedHash,
          account: AccountId,
          apis: z.array(z.string().min(1)).min(1),
          targets_h: z.array(KeyedHash).min(1),
          from: IsoDateTime,
          to: IsoDateTime,
        }),
      )
      .optional(),
    event_window: z.strictObject({ from: IsoDateTime, to: IsoDateTime }).optional(),
    event_windows: z
      .array(
        z.strictObject({
          account: AccountId,
          region: Region,
          from: IsoDateTime,
          to: IsoDateTime,
          source: EventRead.shape.source.optional(),
          normalized_names: z.array(z.string()).optional(),
        }),
      )
      .optional(),
    read_end: IsoDateTime.optional(),
  }),
  evidence: z.array(EvidenceRecord).default([]),
  changes: z.array(ChangeRecord).default([]),
  events: z.array(EventRecord).default([]),
  scoped_history: ScopedHistory.optional(),
  aggregates: BehavioralAggregates.nullable().default(null),
  sync_history: BehavioralAggregates.optional(),
  sync_predecessors: z.array(Finding).max(512).optional(),
  receipts: z.array(CollectorReceipt).default([]),
  controls: z.array(ControlResult).default([]),
  regions_by_account: z.record(AccountId, z.array(Region)).default({}),
  clusters: z.array(ClusterRef).default([]),
  // The per-name event reads of each account-region, when the run has them: what vouches for an event need, or for
  // V-027's object data, at that scope. Absent, nothing is vouched by name.
  event_families: z
    .array(z.strictObject({ account: AccountId, region: Region, families: z.array(EventFamilyCoverage) }))
    .optional(),
  policy: z
    .strictObject({
      policy: PolicyFile.prefault({}),
      allowlists: Allowlists.prefault({}),
      suppressions: z.array(Suppression).default([]),
      // Console class decisions that verified this run; fixtures default to none.
      class_acceptances: z.array(ClassAcceptance).default([]),
      invalid_suppressions: z
        .array(
          z.strictObject({
            index: NonNegInt,
            issues: z.array(z.strictObject({ path: z.string(), message: z.string() })),
          }),
        )
        .default([]),
      hashes: PolicyHashesSchema.prefault({
        config_hash: ZERO_HASH,
        suppressions_hash: ZERO_HASH,
        allowlists_hash: ZERO_HASH,
      }),
      // assets.signing_apis as resource entries with their account (rules/iam/privilege.ts signingApiRefs); a run
      // keys them, a fixture seeds them.
      signing_apis_h: z
        .array(
          z.strictObject({
            h: z.string().regex(/^(?:wild:)?[0-9a-f]{32}$/, "expected a keyed resource entry"),
            account: AccountId,
          }),
        )
        .default([]),
      // keyed(entry) per assets.public_by_design entry; a run fills it from the keyring, a fixture seeds it.
      public_by_design_h: z.array(KeyedHash).default([]),
      // keyed(arn) per allowlists.dormant_by_design entry with its kind and dates, lapsed ones included; the same way.
      dormant_by_design_h: z.array(DormantByDesignKeyed).default([]),
      // keyed(arn) per allowlists.cluster_admins entry with its dates, lapsed ones included; the same way.
      cluster_admins_h: z.array(ClusterAdminKeyed).default([]),
      // keyed(name) per allowlists.intentionally_public_buckets / assets.sensitive_buckets entry; the same way.
      intentionally_public_buckets_h: z.array(IntentionallyPublicKeyed).default([]),
      sensitive_buckets_h: z.array(KeyedHash).default([]),
      // keyed(host) per allowlists.image_registries entry (V-023); the same way.
      image_registries_h: z.array(KeyedHash).default([]),
      // keyed(id) per policy.revocations entry with its kind and time (V-016); a run keys them, a fixture seeds them.
      revocations_h: z.array(RevocationKeyed).default([]),
      // the roster approvals: the quorum the console decisions here were read under; a
      // fixture that sets none reads the default, one operator.
      approvals: ApprovalQuorum.prefault({}),
    })
    .check((ctx) => {
      // The ledger reader hands over a console CRITICAL suppression only once it has the quorum, so one with fewer
      // distinct approvers is a defect upstream: refused here, before it can hold a finding, as I8 would refuse it.
      const quorum = ctx.value.approvals.critical_suppress;
      ctx.value.suppressions.forEach((s, i) => {
        if (approvalHeld(s, quorum)) return;
        addIssue(
          ctx,
          ["suppressions", i, "approved_by"],
          `${s.id} silences a CRITICAL with ${new Set(s.approved_by ?? []).size} distinct approved_by, and approvals.critical_suppress is ${quorum}`,
        );
      });
    })
    .prefault({}),
  history: z
    .strictObject({
      baseline: z.array(Finding).default([]),
      revocations: z.array(RevocationKeyed).optional(),
      resolved: z
        .array(z.strictObject({ fingerprint: Sha256Hex, resolved_at: IsoDateTime, principal_h: KeyedHash.optional() }))
        .default([]),
      // The burst rows the other chain's boards told (rules/shared/bursts.ts ToldElsewhere).
      elsewhere: z
        .array(
          z.strictObject({
            fingerprint: Sha256Hex,
            bursts: z.number().int().positive(),
            first: z.string().max(40),
            last: z.string().max(40),
            until: z.string().max(40).optional(),
            sittings: z.number().int().nonnegative().optional(),
          }),
        )
        .max(50_000)
        .default([]),
    })
    .prefault({}),
  self: z
    .strictObject({
      signals: z.array(SelfSignalSchema).default([]),
      learning_families: z
        .array(z.strictObject({ account: AccountId, family: EventFamily, days_observed: NonNegInt }))
        .default([]),
    })
    .prefault({}),
  // Engine feedback for meta rules; a run populates it from the detect phase, a fixture may seed it.
  engine: EngineFeedbackSchema.prefault({}),
  // The run's embers by registry hash (V-045, types.ts EmberView); absent when none are registered.
  embers: z
    .strictObject({
      touch_decisions: z
        .record(z.string(), z.record(z.string(), z.strictObject({ label: z.enum(EMBER_LABELS), decision: Sha256Hex })))
        .optional(),
      key_coverage: z
        .array(
          z.strictObject({
            account: AccountId,
            region: Region,
            keys: z.array(
              z.strictObject({
                h: EmberHash,
                state: z.enum(["observed", "unobserved"]),
                reason: z.enum(["over_cap", "not_listed", "unread"]).optional(),
                stop: Token.optional(),
              }),
            ),
          }),
        )
        .default([]),
      state: z
        .array(
          z.strictObject({
            kind: z.enum(EMBER_TOUCH_KINDS),
            h: EmberHash,
            account: AccountId.optional(),
            eid: Eid,
            found: z.union([z.boolean(), z.literal("unknown")]),
            inactive: z.boolean().optional(),
            trust_changed: z.boolean().optional(),
            policy_changed: z.boolean().optional(),
            attached: z.boolean().optional(),
            last_used_moved: z.union([z.boolean(), z.literal("unknown")]).optional(),
          }),
        )
        .default([]),
      // Whether `state` was read from the snapshot.
      state_read: z.boolean().default(true),
      // The embers whose state this run could not judge, by account when known; V-045 holds the state checks UNOBSERVED
      // there and judges every other ember as usual.
      state_gaps: z
        .array(z.strictObject({ account: AccountId.optional() }))
        .max(512)
        .default([]),
    })
    .optional(),
  // The run's vulnerability result (src/vulns/view.ts): matches with their facts and the receipts' cells. Absent when
  // the scanner did not run; V-046 to V-050 are then UNOBSERVED, never clean.
  vulns: VulnView.optional(),
  vulnKnowledgeMissing: z.boolean().optional(),
  vulnEc2BlindInternet: z.record(Eid, z.boolean()).optional(),
  // The attack graph the run built, as counts: edges by kind and whether the graph is whole. A rule that asks "does
  // anything in this estate sign with that key" reads these; it never reads a node, a key or a name.
  graph: GraphSummary.optional(),
  // The newest chained full run's state, read by an hourly run whose checks need state (state/held.ts).
  held: z
    .strictObject({
      status: z.enum(["read", "none", "unreadable"]),
      run_id: RunId.nullable(),
      age_hours: z.number().min(0).nullable(),
      evidence: z.array(EvidenceRecord).default([]),
      receipts: z.array(CollectorReceipt).default([]),
      regions_by_account: z.record(AccountId, z.array(Region)).default({}),
      clusters: z.array(ClusterRef).default([]),
    })
    .optional(),
});
export type RuleCtxInput = z.input<typeof RuleCtxInput>;
export type RuleCtxData = z.output<typeof RuleCtxInput>;

// The run's rules input, validated one record at a time (run/analyse.ts rulesStage). Any invalid record re-runs the
// whole parse, so the error is the one it always raised.
const RECORD_ARRAYS = {
  evidence: EvidenceRecord,
  changes: ChangeRecord,
  events: EventRecord,
  receipts: CollectorReceipt,
  controls: ControlResult,
} as const;
type RecordArray = keyof typeof RECORD_ARRAYS | "baseline";

export interface InputRecords {
  // Records that are the run's own objects, and records the schema rewrote and the rules read as parsed copies.
  shared: number;
  copied: number;
}

export interface ParsedRuleCtx {
  data: RuleCtxData;
  records: Record<RecordArray, InputRecords>;
}

// Plain JSON data compared with key order: two values are the same when a reader iterating either sees the same.
function sameData(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== "object" || typeof b !== "object" || a === null || b === null) return false;
  if (Array.isArray(a) !== Array.isArray(b) || Object.getPrototypeOf(a) !== Object.getPrototypeOf(b)) return false;
  const ka = Object.keys(a);
  const kb = Object.keys(b);
  if (ka.length !== kb.length) return false;
  for (let i = 0; i < ka.length; i += 1) {
    const k = ka[i] as string;
    if (k !== kb[i]) return false;
    if (!sameData((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k])) return false;
  }
  return true;
}

function validated<T>(
  schema: z.ZodType<T>,
  items: unknown,
  counts: InputRecords,
): { ok: true; records: T[] } | { ok: false } {
  if (items === undefined) return { ok: true, records: [] };
  if (!Array.isArray(items)) return { ok: false };
  const records: T[] = new Array(items.length);
  for (let i = 0; i < items.length; i += 1) {
    const item: unknown = items[i];
    const r = schema.safeParse(item);
    if (!r.success) return { ok: false };
    if (sameData(item, r.data)) {
      records[i] = item as T;
      counts.shared += 1;
    } else {
      records[i] = r.data;
      counts.copied += 1;
    }
  }
  return { ok: true, records };
}

// Puts the run's own value back in a parsed copy wherever the schema returned it unchanged. The history and the event
// reads hold an entry per account and region, so a copy of either grows with the estate. A value the schema rewrote, or
// whose keys it reordered, stays parsed; what it holds is still shared.
function shareUnchanged(raw: unknown, parsed: unknown): void {
  if (typeof raw !== "object" || typeof parsed !== "object" || raw === null || parsed === null) return;
  const own = raw as Record<string, unknown>;
  const out = parsed as Record<string, unknown>;
  for (const k of Object.keys(out)) {
    if (sameData(own[k], out[k])) out[k] = own[k];
    else shareUnchanged(own[k], out[k]);
  }
}

// Typed as RuleCtxInput.parse is: the input is checked here, not by the caller's types.
export function parseRuleCtxInput(input: unknown): ParsedRuleCtx {
  const records = Object.fromEntries(
    [...Object.keys(RECORD_ARRAYS), "baseline"].map((k) => [k, { shared: 0, copied: 0 }]),
  ) as Record<RecordArray, InputRecords>;
  // Whatever is not plainly a record array goes the old way, whole: the error, if there is one, is the old error.
  const whole = (): ParsedRuleCtx => {
    const data = RuleCtxInput.parse(input);
    const copied = (n: number): InputRecords => ({ shared: 0, copied: n });
    return {
      data,
      records: {
        evidence: copied(data.evidence.length),
        changes: copied(data.changes.length),
        events: copied(data.events.length),
        receipts: copied(data.receipts.length),
        controls: copied(data.controls.length),
        baseline: copied(data.history.baseline.length),
      },
    };
  };
  if (input === null || typeof input !== "object" || Array.isArray(input)) return whole();
  const raw = input as Record<string, unknown>;
  const history = raw.history;
  if (history !== undefined && (history === null || typeof history !== "object" || Array.isArray(history))) {
    return whole();
  }
  const out: Partial<Record<RecordArray, unknown[]>> = {};
  for (const key of Object.keys(RECORD_ARRAYS) as (keyof typeof RECORD_ARRAYS)[]) {
    const v = validated(RECORD_ARRAYS[key] as z.ZodType<unknown>, raw[key], records[key]);
    if (!v.ok) return whole();
    out[key] = v.records;
  }
  const board = validated(Finding, (history as { baseline?: unknown } | undefined)?.baseline, records.baseline);
  if (!board.ok) return whole();
  // The rest — run, clock, policy, history.resolved, the self signals — in one parse, with the record arrays empty.
  const rawHeld = raw.held;
  if (rawHeld !== undefined && (rawHeld === null || typeof rawHeld !== "object" || Array.isArray(rawHeld))) {
    return whole();
  }
  const heldEvidence = validated(EvidenceRecord, (rawHeld as { evidence?: unknown } | undefined)?.evidence, {
    shared: 0,
    copied: 0,
  });
  if (!heldEvidence.ok) return whole();
  const shell = RuleCtxInput.safeParse({
    ...raw,
    evidence: [],
    changes: [],
    events: [],
    receipts: [],
    controls: [],
    ...(history === undefined ? {} : { history: { ...(history as object), baseline: [] } }),
    ...(rawHeld === undefined ? {} : { held: { ...(rawHeld as object), evidence: [] } }),
  });
  if (!shell.success) return whole();
  shareUnchanged(raw.scoped_history, shell.data.scoped_history);
  shareUnchanged(raw.event_families, shell.data.event_families);
  const data: RuleCtxData = {
    ...shell.data,
    evidence: out.evidence as RuleCtxData["evidence"],
    changes: out.changes as RuleCtxData["changes"],
    events: out.events as RuleCtxData["events"],
    receipts: out.receipts as RuleCtxData["receipts"],
    controls: out.controls as RuleCtxData["controls"],
    history: { ...shell.data.history, baseline: board.records },
    ...(shell.data.held === undefined ? {} : { held: { ...shell.data.held, evidence: heldEvidence.records } }),
  };
  return { data, records };
}

// How the per-name reads judge an event need over an account, or one region of it: `vouched` when every judged scope
// drained what the need names, `partial` when a scope read the family but not that, `unread` when none read the family,
// and `unjudged` when no scope without a trail receipt has per-name receipts (the trail's receipt is then the judge).
export type FamilyJudgement = "vouched" | "partial" | "unread" | "unjudged";

export function judgeEventNeed(
  coverage: Pick<CoverageView, "eventFamilies" | "regions_by_account" | "receiptsFor">,
  need: EventNeed,
  account: AccountId,
  region?: string,
): FamilyJudgement {
  if (coverage.eventFamilies === undefined) return "unjudged";
  const regions =
    region !== undefined && region !== GLOBAL_REGION ? [region] : (coverage.regions_by_account[account] ?? []);
  const trail = coverage.receiptsFor("cloudtrail-events", account);
  const judged = regions.flatMap((r) => {
    if (trail.some((t) => t.region === r)) return [];
    const families = coverage.eventFamilies?.({ account, region: r } as ScopeRef);
    return families === undefined ? [] : [families];
  });
  if (judged.length === 0) return "unjudged";
  const family = parseEventNeed(need).family;
  if (judged.every((f) => eventNeedVouched(need, f))) return "vouched";
  return judged.some((f) => f.some((x) => x.family === family)) ? "partial" : "unread";
}

export function collectorForNeed(need: RuleNeed): CollectorId | null {
  if (need.startsWith("ev:")) return "cloudtrail-events";
  return KIND_COLLECTOR[need as EvidenceKind];
}

// Whether a declared gap on `collector`'s receipt leaves `need` unread. An unmapped subject covers every need of
// its collector.
export function declaredCovers(collector: CollectorId, subject: string, need: RuleNeed): boolean {
  const kinds = declaredKinds(collector, subject);
  return kinds === undefined || kinds.includes(need as EvidenceKind);
}

function receiptMatchesScope(r: CollectorReceipt, scope: ScopeRef): boolean {
  if (r.account !== scope.account) return false;
  if (scope.cluster !== undefined)
    return (
      sameScope(r.cluster, scope.cluster) &&
      (!scope.region || !r.cluster_region || sameScope(scope.region, r.cluster_region))
    );
  if (scope.region !== undefined) return sameScope(r.region, scope.region);
  return true;
}

// The receipts that vouch for a collector at `scope`; an account-granular collector leaves one receipt per account, and
// it vouches for the other regions too.
function receiptsVouching(
  receipts: readonly CollectorReceipt[],
  collector: CollectorId,
  scope: ScopeRef,
): readonly CollectorReceipt[] {
  const matching = receipts.filter((r) => r.collector === collector && receiptMatchesScope(r, scope));
  if (matching.length > 0 || scope.cluster !== undefined || !ACCOUNT_GRANULAR_COLLECTORS.has(collector))
    return matching;
  return receipts.filter((r) => r.collector === collector && r.account === scope.account);
}

function worst(statuses: readonly NeedStatus[]): NeedStatus {
  let out: NeedStatus = "ABSENT";
  let first = true;
  for (const s of statuses) {
    if (first || STATUS_RANK[s] > STATUS_RANK[out]) out = s;
    first = false;
  }
  return out;
}

export function buildCoverage(
  data: Pick<RuleCtxData, "receipts" | "controls" | "regions_by_account" | "clusters"> &
    Partial<Pick<RuleCtxData, "event_families" | "vulns">>,
): CoverageView {
  const receipts = data.receipts;
  const controls = [...data.controls, ...receipts.flatMap((r) => r.controls)];
  const read = data.event_families;
  const familyOf =
    read === undefined
      ? undefined
      : (scope: ScopeRef) => {
          if (scope.region === undefined) return undefined;
          return read.find((r) => r.account === scope.account && sameScope(r.region, scope.region))?.families;
        };
  return {
    ...(familyOf === undefined ? {} : { eventFamilies: familyOf }),
    receipts,
    controls,
    regions_by_account: data.regions_by_account,
    clusters: data.clusters,
    receiptsFor(collector, account) {
      return receipts.filter((r) => r.collector === collector && (account === undefined || r.account === account));
    },
    // The inventory kinds have no collector receipt: the vulns receipts' cells vouch for them (src/vulns/view.ts).
    ...(data.vulns ? { vulnCells: data.vulns.cells } : {}),
    vulnReceiptsFor(need) {
      return isVulnNeed(need) ? needReceipts(data.vulns, need as EvidenceKind) : undefined;
    },
    needStatus(need, scope) {
      if (isVulnNeed(need)) {
        return worst(
          needReceipts(data.vulns, need as EvidenceKind)
            .filter(
              (r) =>
                r.account === scope.account &&
                (scope.region === undefined || r.region === undefined || sameScope(r.region, scope.region)) &&
                (scope.cluster === undefined || r.cluster === undefined || sameScope(r.cluster, scope.cluster)),
            )
            .map((r) => r.status),
        );
      }
      if (need.startsWith("ev:") && scope.cluster === undefined) {
        const judged = judgeEventNeed(
          {
            ...(familyOf === undefined ? {} : { eventFamilies: familyOf }),
            regions_by_account: data.regions_by_account,
            receiptsFor: (collector, account) =>
              receipts.filter((r) => r.collector === collector && (account === undefined || r.account === account)),
          },
          need as EventNeed,
          scope.account,
          scope.region,
        );
        if (judged !== "unjudged") return { vouched: "OK", partial: "PARTIAL", unread: "ABSENT" }[judged] as NeedStatus;
      }
      const collector = collectorForNeed(need);
      if (collector === null) return "ABSENT";
      return worst(receiptsVouching(receipts, collector, scope).map((r) => r.status));
    },
    // The receipt is OK and the scope drained, but a declared gap left members of this kind unseen: a claim that no
    // record of the kind has some property is silent about exactly them (I1).
    declaredUnread(need, scope) {
      const collector = collectorForNeed(need);
      if (collector === null) return false;
      return receiptsVouching(receipts, collector, scope).some((r) =>
        (r.declared ?? []).some((d) => declaredCovers(collector, d.subject, need)),
      );
    },
    controlStatus(id: ControlId, scope: ScopeRef): ControlStatus | "ABSENT" {
      const matching = controls.filter(
        (c) =>
          c.control_id === id &&
          c.scope.account === scope.account &&
          (scope.region === undefined ||
            c.scope.region === undefined ||
            sameScope(c.scope.region, scope.region) ||
            // IAM/STS/global services are read in GLOBAL_REGION (I4): a global finding matches that region's control.
            (scope.region === "global" && c.scope.region === GLOBAL_REGION)) &&
          (scope.cluster === undefined || c.scope.cluster === undefined || sameScope(c.scope.cluster, scope.cluster)),
      );
      if (matching.length === 0) return "ABSENT";
      if (matching.some((c) => c.status === "FAIL")) return "FAIL";
      if (matching.some((c) => c.status === "NA")) return "NA";
      return "PASS";
    },
  };
}

export function buildHistory(data: RuleCtxData["history"]): FindingHistory {
  const resolved: ResolvedRecord[] = data.resolved;
  return {
    baseline: data.baseline,
    ...(data.revocations ? { revocations: data.revocations } : {}),
    resolved,
    elsewhere: data.elsewhere,
    resolvedWithin(fingerprint, days, now) {
      const nowMs = Date.parse(now);
      return resolved.find((r) => {
        const at = Date.parse(r.resolved_at);
        return r.fingerprint === fingerprint && at <= nowMs && nowMs - at <= days * DAY_MS;
      });
    },
  };
}

// Materialises the indexed views a rule reads. Validates nothing: callers pass RuleCtxInput.parse() output.
function snapshotOf(evidence: readonly EvidenceRecord[]): Snapshot {
  const byKind = new Map<EvidenceKind, EvidenceRecord[]>();
  const byEid = new Map<Eid, EvidenceRecord>();
  for (const e of evidence) {
    byEid.set(e.eid, e);
    const list = byKind.get(e.kind);
    if (list === undefined) byKind.set(e.kind, [e]);
    else list.push(e);
  }
  return { evidence, byKind: (kind) => byKind.get(kind) ?? [], byEid: (eid) => byEid.get(eid) };
}

// The held state as the engine and the rules read it: the full run's snapshot and its own receipts.
function heldOf(held: NonNullable<RuleCtxData["held"]>): HeldState {
  return {
    status: held.status,
    run_id: held.run_id,
    age_hours: held.age_hours,
    snapshot: snapshotOf(held.evidence),
    coverage: buildCoverage({
      receipts: held.receipts,
      controls: [],
      regions_by_account: held.regions_by_account,
      clusters: held.clusters,
    }),
  };
}

export function buildRuleCtx(
  data: RuleCtxData,
  engine: EngineFeedback = data.engine ?? EMPTY_FEEDBACK,
  recorder?: FactRecorder,
): RuleCtx {
  const changeByEid = new Map<Eid, ChangeRecord>(data.changes.map((c) => [c.eid, c]));
  const base: Omit<RuleCtx, "facts"> = {
    clock: { now: data.clock.now },
    run: data.run,
    snapshot: snapshotOf(data.evidence),
    ...(data.held === undefined ? {} : { held: heldOf(data.held) }),
    diff: { changes: data.changes, byEid: (eid) => changeByEid.get(eid) },
    events: data.events,
    ...(data.scoped_history ? { scoped_history: data.scoped_history } : {}),
    aggregates: data.aggregates,
    ...(data.sync_history === undefined ? {} : { sync_history: data.sync_history }),
    ...(data.sync_predecessors === undefined ? {} : { sync_predecessors: data.sync_predecessors }),
    coverage: buildCoverage(data),
    policy: data.policy,
    history: buildHistory(data.history),
    self: data.self,
    engine,
    ...(data.embers === undefined ? {} : { embers: data.embers }),
    ...(data.vulns === undefined ? {} : { vulns: data.vulns }),
    ...(data.vulnKnowledgeMissing === true ? { vulnKnowledgeMissing: true } : {}),
    ...(data.vulnEc2BlindInternet === undefined ? {} : { vulnEc2BlindInternet: data.vulnEc2BlindInternet }),
    ...(data.graph === undefined ? {} : { graph: data.graph }),
  };
  return { ...base, facts: buildGradingFacts(base, recorder) };
}

export function withFeedback(ctx: RuleCtx, engine: EngineFeedback): RuleCtx {
  return { ...ctx, engine };
}

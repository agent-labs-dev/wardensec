import type { EmberDisposition } from "../embers/controls.js";
import type {
  AccountId,
  Allowlists,
  ApprovalQuorum,
  BaselineStatus,
  BehavioralAggregates,
  ChangeRecord,
  ClassAcceptance,
  CloudTrailSource,
  ClusterAdminKeyed,
  ClusterName,
  ClusterRef,
  CollectorId,
  CollectorReceipt,
  ControlId,
  ControlResult,
  ControlStatus,
  DormantByDesignKeyed,
  Eid,
  EventFamily,
  EventFamilyCoverage,
  EventName,
  EventNeed,
  EventRead,
  EventRecord,
  EvidenceKind,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  FindingId,
  FindingMode,
  InstanceId,
  IntentionallyPublicKeyed,
  InvalidSuppression,
  IsoDateTime,
  KeyedHash,
  Pack,
  PolicyDeltaSummary,
  PolicyFile,
  PolicyHashes,
  ReceiptReason,
  ReceiptStatus,
  Region,
  RegionOrGlobal,
  RevocationKeyed,
  RuleId,
  RuleVersion,
  RunId,
  Sev,
  Sha256Hex,
  SourceRef,
  Suppression,
  SuppressionId,
  TemplateId,
  Token,
} from "../model/index.js";
import type { RunProfile } from "../model/profile.js";
import type { ScopedHistory } from "../model/scoped-history.js";
import type { TrailRead } from "../normalise/trail.js";
import type { NeedReceipt, VulnView } from "../vulns/view.js";
import type { GraphSummary } from "./ctx.js";
import type { GradingFacts } from "./facts/index.js";
import type { SelfCode } from "./selfcodes.js";
import type { ToldElsewhere } from "./shared/bursts.js";

// rule encoding. A rule is pure: (snapshot, diff, events, aggregates, policy, clock) -> Finding[] (5a).
export type RuleNeed = EvidenceKind | EventNeed;

// The fact a rule's findings name their check in (`facet` is V-012's).
export type CheckFact = "check" | "code" | "facet";

// One check of a rule: the value the rule writes into `facts[checkFact]`, and what makes THIS check skip. A missing
// need skips its own check, never the rule's others; an event need may name one event name (`ev:tamper/StopLogging`),
// so a flood on another name of the family leaves it met.
export interface CheckDecl {
  readonly id: string;
  readonly mode: FindingMode;
  readonly needs: readonly RuleNeed[];
  // Read when present; absent → a coverage note, never a skip.
  readonly optional?: readonly RuleNeed[];
  // An hourly check that also needs state reads the newest full run's snapshot; `optional` state is a note, not a skip.
  readonly snapshot_needs?: {
    readonly kinds: readonly EvidenceKind[];
    readonly max_age_hours: number;
    readonly optional?: boolean;
  };
  // A record check names the fact holding its input record kind. It can limit which kinds it reads.
  readonly record_kind_fact?: string;
  readonly record_kinds?: readonly EvidenceKind[];
  readonly controls?: readonly ControlId[];
  // The static titles this check emits; a title belongs to at most one check.
  readonly titles?: readonly string[];
}

export interface RuleFixtures {
  positive: string[];
  negative: string[];
  // empty => UNOBSERVED asserted (I9)
  empty: string[];
}

export interface Rule {
  id: `V-${string}`;
  version: RuleVersion;
  title: string;
  // Every other static title the rule may emit (the projector admits static rule titles and nothing else).
  titles?: readonly string[];
  // core always; others only when rules.packs lists them
  pack: Pack;
  mode: FindingMode[];
  // floor, ceiling; the model may only rank inside it
  band: [Sev, Sev];
  /** Values compared by the rule and documented in the public catalogue, in the stated units. */
  thresholds?: Readonly<Record<string, number>>;
  // "aws ID-05", "CIS 1.12", "attck T1098.001"
  sources: SourceRef[];
  // any kind/family missing or not OK for a scope => UNOBSERVED
  needs: RuleNeed[];
  // drives the LookupEvents family list / Insights queries
  eventWatch?: EventName[];
  // Per-check needs: when `checks` is present, `needs` is their union and every finding names its check in
  // `facts[checkFact]`.
  checkFact?: CheckFact;
  checks?: readonly CheckDecl[];
  // behavioural only; below => hard-threshold variant, state LEARNING
  warmDays?: number;
  // must PASS for absence-based output
  controls?: ControlId[];
  // Checks that are acts, and checks that are conditions even read as a change (engine.ts actedOf).
  acts?: readonly string[];
  conditions?: readonly string[];
  evaluate(ctx: RuleCtx): Finding[];
  // Scopes the rule itself knows it could not see this run, beyond what receipts say (V-045: an ember key the uniform
  // sweep left out).
  unobserved?(ctx: RuleCtx): readonly UnobservedScope[];
  // Checks whose evaluation rests on run wiring that receipts cannot vouch for (V-045: the ember match set built from
  // the signed set this run), each with the need it is reported under.
  unwired?(ctx: RuleCtx): readonly { readonly check: string; readonly need: RuleNeed }[];
  fingerprint(f: Finding): Sha256Hex;
  // static; read-only or reversible; never a mutating paste-command
  remediation: TemplateId;
  // Other templates a sub-finding may name (FindingSpec.remediation); the catalog lists them beside the rule's own.
  remediations?: readonly TemplateId[];
  fixtures: RuleFixtures;
}

export interface Clock {
  readonly now: IsoDateTime;
}

export interface RunInfo {
  readonly run_id: RunId;
  readonly instance_id: InstanceId;
  // The account the hub role lives in; self findings with no other scope land here.
  readonly hub_account: AccountId;
  readonly bootstrap: boolean;
  // The manifest's watching_since: events before it were never seen live. Absent, unknown.
  readonly watching_since?: IsoDateTime;
  // a `log` run is the hourly companion. Absent reads as full.
  readonly profile?: RunProfile;
  readonly packs: readonly Pack[];
  readonly baseline_status: BaselineStatus;
  // cloudtrail.source: auto/cwlogs require CloudWatch Logs delivery on the org trail, lookup/lake decline it;
  // V-002's LG-04 clause reads it. Absent = the run did not say, and the clause is UNOBSERVED.
  readonly cloudtrail_source?: CloudTrailSource;
  // The install's own principals as keyed ARN hashes (run/self.ts installPrincipals): what V-003 and V-009 hold a
  // created role or a Pod Identity binding against before grading it. Equality on hashes the install itself produced,
  // never a name pattern (I5); an empty list attributes nothing.
  readonly self_principals_h: readonly KeyedHash[];
  // The same roles keyed as the normaliser keys a created role's name (normalise/lineage.ts roleKey): what a change
  // check, which holds no record of a role made since the full run, matches a CreateRole's lineage.role_h against.
  readonly self_role_names_h?: readonly KeyedHash[];
  // The install's one role that reads secret values (run/self.ts), so V-018's burst does not judge it.
  readonly self_secret_reader_h?: KeyedHash;
  readonly self_setup_h?: readonly KeyedHash[];
  // Exact role ARN hash to its allowed account-local boundary ARN hashes. Older inputs only supplied the hub boundary.
  readonly self_boundaries_h?: Readonly<Record<KeyedHash, readonly KeyedHash[]>>;
  readonly self_boundary_h?: KeyedHash;
  // keyed(instance id): the namespace the install's own Pod Identity bindings live in.
  readonly self_namespace_h?: KeyedHash;
  // keyed(identity) for every config admission.managers entry (run/analyse.ts): the GitOps identity the VAP admits,
  // which V-029 holds a service account's or an impersonation target's keyed username against. Empty attributes
  // nothing: no request is the deployer's.
  readonly admission_managers_h: readonly KeyedHash[];
  // keyed(bare name) of the install's own alarm path (run/self.ts installAlarmPath): what V-024 SELF_ALARM_PATH_CUT
  // matches an alarm-path call's target hashes against. Absent = the run did not wire it, and the check is UNOBSERVED.
  readonly self_alarm_path_h?: SelfAlarmPathKeyed;
  // The deploy role and the roles that open its window (run/self.ts keyedDeployRoles): what
  // rules/shared/deployment.ts proves the install's own deployment by. Absent, none is proven.
  readonly self_deploy?: SelfDeployKeyed;
  readonly prior_trails?: readonly TrailRead[];
  // The documents the adopted release gives each install policy, by keyed ARN (run/self-policies.ts signedPolicies).
  readonly self_policy_documents_h?: Readonly<Record<KeyedHash, readonly KeyedHash[]>>;
  readonly self_access_clusters?: readonly { region: Region; name_h: KeyedHash }[];
  readonly self_deployment_writers_h?: readonly KeyedHash[];
  // The install's own works in its namespace, keyed (run/kube-own.ts; V-029). Absent, no write is the install's own.
  readonly self_kube_works?: readonly KubeWorkKeyed[];
  // The act-role sessions of acts a person signed, from the undo ledger the run read (defend/own-acts.ts), keyed:
  // what rules/shared/defend-acts.ts proves Defend's own signed work by. Absent or empty, no call is.
  readonly self_defend_sessions?: readonly SelfDefendSessionKeyed[];
  readonly event_window?: { readonly from: IsoDateTime; readonly to: IsoDateTime };
  readonly event_windows?: readonly {
    readonly account: AccountId;
    readonly region: Region;
    readonly from: IsoDateTime;
    readonly to: IsoDateTime;
    readonly source?: EventRead["source"];
    readonly normalized_names?: readonly string[];
  }[];
  readonly read_end?: IsoDateTime; // run/analyse.ts readEndOf, as the evidence store holds it
}

// One work: its writer (writer_h, absent for any node) and its objects (names_h, absent for any name).
export interface KubeWorkKeyed {
  readonly identity: "service_account" | "node";
  readonly writer_h?: KeyedHash;
  readonly api_group: string;
  readonly resource: string;
  readonly subresource: string;
  readonly verbs: readonly string[];
  readonly names_h?: readonly KeyedHash[];
}

// One act-role session of a signed act: its key, its role, its account, the operations and resources (each IAM role or
// user also keyed as a call naming it carries it, lineage.role_h and user_h) the recorded calls name, and its life.
export interface SelfDefendSessionKeyed {
  readonly act12: string;
  readonly mode: "act" | "revert";
  readonly key_h: KeyedHash;
  readonly role_h: KeyedHash;
  readonly account: AccountId;
  readonly apis: readonly string[];
  readonly targets_h: readonly KeyedHash[];
  readonly from: IsoDateTime;
  readonly to: IsoDateTime;
}

export interface SelfDeployKeyed {
  readonly role_h: KeyedHash;
  readonly name_h: KeyedHash;
  readonly openers_h: readonly KeyedHash[];
  readonly installer_h?: KeyedHash;
}

export interface SelfAlarmPathKeyed {
  readonly alarms: readonly KeyedHash[];
  readonly topics: readonly KeyedHash[];
  readonly rules: readonly KeyedHash[];
  readonly log_groups: readonly KeyedHash[];
}

// account x region, account x cluster, or account x "global" (IAM/STS/Organizations, I4).
export interface ScopeRef {
  readonly account: AccountId;
  readonly region?: RegionOrGlobal;
  readonly cluster?: ClusterName;
}

export interface Snapshot {
  readonly evidence: readonly EvidenceRecord[];
  byKind(kind: EvidenceKind): readonly EvidenceRecord[];
  byEid(eid: Eid): EvidenceRecord | undefined;
}

export interface Diff {
  readonly changes: readonly ChangeRecord[];
  byEid(eid: Eid): ChangeRecord | undefined;
}

export type NeedStatus = ReceiptStatus | "ABSENT";

export interface CoverageView {
  readonly receipts: readonly CollectorReceipt[];
  // Receipt-embedded and standalone control results, flattened.
  readonly controls: readonly ControlResult[];
  readonly regions_by_account: Readonly<Record<AccountId, readonly Region[]>>;
  readonly clusters: readonly ClusterRef[];
  receiptsFor(collector: CollectorId, account?: AccountId): readonly CollectorReceipt[];
  // Worst status among the receipts that vouch for `need` at `scope`; ABSENT when none exists.
  needStatus(need: RuleNeed, scope: ScopeRef): NeedStatus;
  // Whether a vouching OK receipt declares members of `need`'s kind unread: an absence claim over that kind is withheld
  // (I1); the receipt's status, and every other kind, stand as they are.
  declaredUnread(need: RuleNeed, scope: ScopeRef): boolean;
  // The per-name receipts of one account-region, where the event-source collectors' outcomes reached the view; absent
  // or undefined means the whole receipt's status is the judge.
  eventFamilies?(scope: ScopeRef): readonly EventFamilyCoverage[] | undefined;
  controlStatus(id: ControlId, scope: ScopeRef): ControlStatus | "ABSENT";
  // The receipts that vouch for an inventory kind (sw.*, insp.*), one per scope, from the vulns receipts' cells
  // (src/vulns/view.ts); undefined for a need a collector's receipt vouches for.
  readonly vulnCells?: VulnView["cells"];
  vulnReceiptsFor?(need: RuleNeed): readonly NeedReceipt[] | undefined;
}

// One policy.assets.signing_apis entry as rules read it (PolicyView.signing_apis_h).
export interface SigningApiRef {
  // A policy resource entry, "<h>" or "wild:<h>", keyed exactly as the normaliser keys a statement's Resource.
  readonly h: string;
  // The account hosting the API: Resource * on execute-api reaches the listed APIs of its own account.
  readonly account: AccountId;
}

export interface PolicyView {
  readonly policy: PolicyFile;
  readonly allowlists: Allowlists;
  readonly suppressions: readonly Suppression[];
  // Console class decisions; absent where a view predates the console.
  readonly class_acceptances?: readonly ClassAcceptance[];
  // the roster approvals: the quorum a console CRITICAL suppression's approvers must meet (I8).
  readonly approvals: ApprovalQuorum;
  readonly invalid_suppressions: readonly InvalidSuppression[];
  readonly hashes: PolicyHashes;
  // policy.assets.signing_apis as resource entries with their account: the join rules/iam/privilege.ts ranks an
  // execute-api:Invoke grant against (tier funds).
  readonly signing_apis_h: readonly SigningApiRef[];
  // keyed(entry) for every policy.assets.public_by_design entry: the join a rule matches an ARN hash against.
  readonly public_by_design_h: readonly KeyedHash[];
  // keyed(arn) for every allowlists.dormant_by_design entry of the effective lists, lapsed ones included, with the
  // dates a rule needs: the join V-041 matches a role's or user's ARN hash against.
  readonly dormant_by_design_h: readonly DormantByDesignKeyed[];
  // keyed(arn) for every allowlists.cluster_admins entry of the effective lists, lapsed ones included: the join V-012
  // matches an access entry's or aws-auth mapping's principal hash against; the same one-step, I10-stated shape.
  readonly cluster_admins_h: readonly ClusterAdminKeyed[];
  // keyed(bucket name) for every allowlists.intentionally_public_buckets entry of the effective lists: the join V-015
  // matches a bucket's stable id against; an entry lowers the public-exposure floor one step, never exempts (I7).
  readonly intentionally_public_buckets_h: readonly IntentionallyPublicKeyed[];
  // keyed(bucket name) for every policy.assets.sensitive_buckets entry (an IaC state bucket belongs here): V-015 raises
  // an unblocked one to CRITICAL. Declared by the operator, never guessed from a name (I5).
  readonly sensitive_buckets_h: readonly KeyedHash[];
  // keyed(host) for every allowlists.image_registries entry of the effective lists: the join V-023 matches a
  // container's registry host hash against (collectors/k8s/podspec.ts imageFacts). Empty: the organisation's ECR
  // registries are the allowed set.
  readonly image_registries_h?: readonly KeyedHash[];
  // keyed(id) for every policy.revocations entry, with its kind and time: the operator-declared half of V-016's
  // revocation set (the events of the window and the RESOLVED history are the derived half). Absent = none.
  readonly revocations_h?: readonly RevocationKeyed[];
}

export interface ResolvedRecord {
  readonly fingerprint: Sha256Hex;
  readonly resolved_at: IsoDateTime;
  // Set for revocation-class findings so post-revocation lineage can key on it.
  readonly principal_h?: KeyedHash;
}

export interface FindingHistory {
  // The baseline run's board.
  readonly baseline: readonly Finding[];
  // RESOLVED index over the last 30 days of findings/ history.
  readonly revocations?: readonly RevocationKeyed[];
  readonly resolved: readonly ResolvedRecord[];
  // The burst rows the other chain's boards told (rules/shared/bursts.ts priorOf).
  readonly elsewhere?: readonly ToldElsewhere[];
  resolvedWithin(fingerprint: Sha256Hex, days: number, now: IsoDateTime): ResolvedRecord | undefined;
}

// One self-integrity observation from selfcheck/*, state/*, the sink preflight or the ledger (1c, 4a, 8b, S).
export interface SelfSignal {
  readonly code: SelfCode;
  readonly account: AccountId;
  readonly region?: RegionOrGlobal;
  readonly cluster?: ClusterName;
  // Static identifier of the drifted object: a collector id, a control id, a fingerprint name.
  readonly subject?: Token;
  readonly facts?: Facts;
  // CRD_GROUPS_UNREADABLE only: HIGH for security_relevant_crd_groups, INFO otherwise.
  readonly security_relevant?: boolean;
}

export interface LearningFamily {
  readonly account: AccountId;
  readonly family: EventFamily;
  readonly days_observed: number;
}

export interface SelfIntegrity {
  readonly signals: readonly SelfSignal[];
  readonly learning_families: readonly LearningFamily[];
}

export interface RuleError {
  readonly rule_id: RuleId;
  // Error class name only; a message is untrusted text.
  readonly error: Token;
}

export type InvariantId = "CONTRACT" | "I1" | "I2" | "I3" | "I4" | "I5" | "I6" | "I7" | "I8" | "I9" | "I11" | "I12";

export interface InvariantViolation {
  readonly invariant: InvariantId;
  readonly rule_id: RuleId;
  readonly finding_id: FindingId;
  // Static phrase; never carries finding content.
  readonly detail: string;
  // The finding's own top-level fields the schema refused (schema rejections only).
  readonly fields?: readonly string[];
}

export interface RejectedFinding {
  readonly rule_id: RuleId;
  readonly finding_id: FindingId;
  readonly violations: readonly InvariantViolation[];
}

export interface UnobservedScope {
  readonly rule_id: RuleId;
  // The check left unobserved, and the fact that names it on a finding; absent = the whole rule.
  readonly check?: string;
  readonly check_fact?: CheckFact;
  // Set for a record check (CheckDecl.record_kind_fact): `need` is a kind, and only findings whose fact names that
  // kind are held.
  readonly kind_fact?: string;
  readonly need: RuleNeed;
  // Absent = no receipt anywhere for the need's collector.
  readonly scope?: ScopeRef;
  readonly status: NeedStatus;
  readonly reason?: ReceiptReason;
  // Set for a check's snapshot need judged in an hourly run: the held state was not read, could not be used, or is
  // older than the check's max_age_hours.
  readonly held?: HeldGap;
}

// A rule, or one check of it, that could not be evaluated: a need with no usable receipt anywhere.
export interface SkippedCheck {
  readonly rule_id: RuleId;
  readonly check?: string;
  readonly missing: readonly RuleNeed[];
}

// One line of the manifest's coverage `needs[]` (OBSERVABILITY-FIT 1.4): per rule, or per check of a rule that declares
// checks, whether its needs were met, which had no usable receipt anywhere, and how many scopes were left unobserved.
export interface NeedsLine {
  readonly rule_id: RuleId;
  readonly check?: string;
  readonly met: boolean;
  readonly missing: readonly RuleNeed[];
  readonly scopes_unmet: number;
  // A check's optional needs with no usable receipt: a coverage note, never a skip.
  readonly optional_missing?: readonly RuleNeed[];
  // A check's snapshot needs the hourly run could not meet from the held state.
  readonly held?: HeldGap;
}

// What meta rules (V-025) see of the engine and policy stages that ran before them.
export interface EngineFeedback {
  readonly errors: readonly RuleError[];
  readonly rejected: readonly RejectedFinding[];
  readonly unobserved: readonly UnobservedScope[];
  readonly skipped: readonly SkippedCheck[];
  readonly orphan_suppressions: readonly SuppressionId[];
  readonly policy_delta: PolicyDeltaSummary | null;
}

export const EMPTY_FEEDBACK: EngineFeedback = {
  errors: [],
  rejected: [],
  unobserved: [],
  skipped: [],
  orphan_suppressions: [],
  policy_delta: null,
};

// The state an hourly check reads (snapshot needs): the snapshot of the newest chained full run, read at the bytes that
// run sealed (its ledger record's objects list), never whatever the key holds now. Only a `log` run carries it; a full
// run's state is its own snapshot.
export type HeldStatus = "read" | "none" | "unreadable";
export type HeldGap = Exclude<HeldStatus, "read"> | "stale";

export interface HeldState {
  readonly status: HeldStatus;
  readonly run_id: RunId | null;
  // Whole hours from the full run's sealed finish to this run's clock; null when nothing was read.
  readonly age_hours: number | null;
  // Only the kinds some check's snapshot_needs names; empty unless read.
  readonly snapshot: Snapshot;
  // The full run's own receipts: a kind it did not read at a scope leaves the check UNOBSERVED there.
  readonly coverage: CoverageView;
}

// What a check with snapshot needs reads its state from: the held full-run snapshot in an hourly run, the run's own
// snapshot otherwise.
export function stateSnapshot(ctx: Pick<RuleCtx, "snapshot" | "held">): Snapshot {
  return ctx.held?.snapshot ?? ctx.snapshot;
}

// The receipts that vouch for that state: the full run's in an hourly run, the run's own otherwise.
export function stateCoverage(ctx: Pick<RuleCtx, "coverage" | "held">): CoverageView {
  return ctx.held?.coverage ?? ctx.coverage;
}

// What a run knows of its embers (V-045), by registry hash only (src/embers/*): the uniform key sweep's coverage per
// account-region, and the wholesale state of each ember. Absent when nothing is registered or the run did not build it;
// V-045 then has nothing to judge.
export interface EmberKeyGapView {
  readonly h: string;
  readonly state: "observed" | "unobserved";
  readonly reason?: "over_cap" | "not_listed" | "unread";
  readonly stop?: string;
}

export interface EmberStateView {
  readonly kind: "access_key" | "role" | "parameter" | "secret" | "kms_key";
  readonly h: string;
  // The account the ember was found in; absent when it was found nowhere (judged at the hub account).
  readonly account?: AccountId;
  // The wholesale record the judgement rests on: the ember's own record when found, otherwise the listing that should
  // have held it.
  readonly eid: Eid;
  // Still exists in the latest wholesale read; "unknown" when that read cannot say (no collector for the kind).
  readonly found: boolean | "unknown";
  readonly inactive?: boolean;
  readonly trust_changed?: boolean;
  readonly policy_changed?: boolean;
  // A policy, group, boundary or login profile added since registration.
  readonly attached?: boolean;
  // A wholesale last-used field (credential report, RoleLastUsed, LastAccessedDate) moved since the last run.
  readonly last_used_moved?: boolean | "unknown";
}

export interface EmberView {
  readonly touch_decisions?: Readonly<Record<string, Readonly<Record<string, EmberDisposition>>>>;
  readonly key_coverage: readonly {
    readonly account: AccountId;
    readonly region: Region;
    readonly keys: readonly EmberKeyGapView[];
  }[];
  readonly state: readonly EmberStateView[];
  // False when the run did not read the embers' state: the state checks are then unwired, never clean.
  readonly state_read?: boolean;
  // The embers whose state the run could not judge (their account's IAM read was not whole, or the account is not
  // known): the state checks are UNOBSERVED at that account, or everywhere for an ember of unknown account.
  readonly state_gaps?: readonly { readonly account?: AccountId }[];
}

// Full-scan-only resolver over names already read and quarantined in this run.
export interface IamPostureEvidence {
  orgPath?(
    source: AccountId,
    member: AccountId,
  ): { units: readonly string[]; root?: string; inventoryComplete: boolean } | undefined;
  arn(hash: KeyedHash): string | undefined;
  pattern(entry: string): string | undefined;
  keyed(value: string): KeyedHash;
  incomplete(record: EvidenceRecord, fields?: readonly FieldPath[]): boolean;
  standalone?: AccountId;
}

export interface RuleCtx {
  readonly iamPosture?: IamPostureEvidence;
  readonly clock: Clock;
  readonly run: RunInfo;
  readonly snapshot: Snapshot;
  // Set in a `log` run only.
  readonly held?: HeldState;
  readonly diff: Diff;
  readonly events: readonly EventRecord[];
  readonly scoped_history?: ScopedHistory;
  readonly aggregates: BehavioralAggregates | null;
  readonly sync_history?: BehavioralAggregates;
  readonly sync_predecessors?: readonly Finding[];
  readonly coverage: CoverageView;
  readonly policy: PolicyView;
  readonly history: FindingHistory;
  readonly self: SelfIntegrity;
  readonly engine: EngineFeedback;
  readonly embers?: EmberView;
  // The run's vulnerability result; absent when the scanner did not run.
  readonly vulns?: VulnView;
  readonly vulnKnowledgeMissing?: boolean;
  readonly vulnEc2BlindInternet?: Readonly<Record<Eid, boolean>>;
  // The run's attack graph as counts; absent when the graph step did not run.
  readonly graph?: GraphSummary;
  // Shared verified facts layer for environment, use, reach, and ownership grading.
  readonly facts: GradingFacts;
}

export function scopeKey(s: ScopeRef): string {
  return `${s.account}/${s.region ?? s.cluster ?? "?"}`;
}

export function isMetaRule(rule: Pick<Rule, "mode">): boolean {
  return rule.mode.includes("meta");
}

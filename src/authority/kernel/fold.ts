import { foundingTranscript } from "./founding-transcript.js";
import { AUTHORITY_LOCK_CAP_S } from "./release-timings.js";
// The fold.
//
// `fold` is the only function that turns stored records into authority. It takes what the reader listed and fetched
// (walk.ts classifies it), the trust data, the STS account and `Now {early, late}`, and returns the state every folder
// derives the same way: the roster, the configured quorums, every decision and where it stands, freezes and
// stand-downs, installed licenses, the policy values that changed, strays, tampering, refusals and alarms.
//
// The accepted chain. Hub records are walked by position. Each is checked in the order of 3.3 and is either accepted
// (it joins the chain: `prev` and `anchor` may name it) or refused with one word from FOLD_REFUSALS. A refused body
// stays refused by body hash (`refused_before`); an accepted body is never accepted twice (`replay`). Strays and
// refused records are never part of the chain and never stop the walk.
//
// Mailbox merge. Mailbox records carry no position. They must float (an `anchor` link); a mailbox record whose body
// the fold already accepted is skipped, and one whose body is later drained into the hub joins the chain there
// without its effect applying twice. Mailbox records never join the chain, so which records are accepted at which
// position never depends on the mailbox listing order. Each mailbox record is merged before the first hub record whose
// LastModified is later than its own; floating kinds only remove power, so applying one early is the safe direction.
//
// Class before checks. A record's class decides the link it must carry, so the kind's class is derived first. Where
// the class depends on the body and the state (a key's own owner, a policy row against the value at that position,
// an approval's target) a record whose class cannot be derived is refused with the kind rule's word at that point.
//
// Decisions, quorum and locks. A record that is not an approval, withdraw, veto or countermand is a decision. Its
// quorum is counted at its own position (quorum.ts), approvals add their signers at theirs, and it becomes active at
// the position of the last approval it needs. Its lock row comes from kinds/index.ts with the facts the fold computed
// (a quorum that falls, a long policy row, a confirm that raises the census, a record that drops it), and its length
// from classes.ts, the solo length when the class wanted two keepers and the census is one. lockState (locks.ts) says
// where it stands, with every veto, withdraw, interference time and countermand relock. Effects apply when it is
// applied: before each record the fold matures every decision whose settle window had passed at that record's
// LastModified (never later than `now.early`), so a record is judged against the state it was written into; at the
// end it matures against `now`. A degraded fold never matures a lock; restraint, which has none, still applies.
//
// Stand-downs and countermand (standdown.ts, freeze.ts). A veto, a `defend.pause` and a freeze of another keeper's key
// are stand-downs: one keeper, at once, countermandable by another keeper within 24 hours unless cosigned. Owner ruling
// I4: a countermand of a freeze is refused when the countermanding keeper holds the frozen credential, because a
// keeper's second passkey usually lives in the same password manager as the first. `judgeCountermand` stays
// permissive and the rule is held here. A veto of a regenesis claim is restraint and is never countermandable.
//
// Key classes (2). The class is stored from the creation ceremony (keepers.ts) and never derived again. On each
// accepted signature the fold moves the counter mark, records BS as the latest backup state seen and the LastModified
// it turned on, and sets `synced_copy_seen` when a synced key reported a counter that did not rise. An assertion
// refused as `key_class_changed` or `key_cloned` raises its alarm (ASSERTION_ALARMS).
//
// Kinds in this kernel. Genesis (verified by genesis.ts against the commitment tag, the STS account and the bucket),
// every keeper and credential kind, quorum.set, recovery.set, witness.bind, regenesis (regenesis.ts), approve,
// withdraw, veto, countermand, defend.pause, license.install, policy.change and the resilience kinds (witness.change,
// witness.channels, witness.ack, ember.drill, ember.except, cluster.enrol, cluster.rekey, cluster.unenrol,
// chain.acknowledge: kinds/*.ts, with their effects in `witness_records`), people.set (its readers in `people`), and
// the distribution kinds (release.adopt in distribution's form, install.params, install.decommission: kinds/*.ts, with
// their effects in `install_records`; the derived manifests and params.json they are judged by arrive in
// `trust.manifests`, by hash), and the exception kinds (suppress, accept_class, pass.extend, and revoke of a quieting
// decision: kinds/exceptions.ts, in force as `exceptions` and `pass_extensions`), and the intelligence kind
// baseline.accept (kinds/baseline-accept.ts, in `intel_records`), and secret.stage (kinds/secret-stage.ts, in
// `secret_records`), and the Proof kinds (proof.order, proof.seal, proof.publish, proof.end, proof.withdraw:
// kinds/proof.ts, in `proof_records`). Every other kind is refused as `kind_not_in_kernel` until the kernel holds its rules;
// refusing is the safe direction for every one of them except restraint, whose rules must be in the kernel first.
//
// The Witness (witness.ts). Genesis may name a Witness in the hub account, bound at position 0 (5). Without one,
// `genesis_witness` stays `waiting` until a Witness bound by `witness.bind` signs a checkpoint naming this genesis.
// Once `witness.bind` takes effect, the newest checkpoint is verified with the bound key: it gates a regenesis claim,
// holds non-floating records under `signing.notice_hold`, and raises WITNESS_SILENT and WITNESS_DISAGREES.
//
// The input is attacker-controlled. No result carries record text other than identifiers the kernel checked, and a
// refusal or an alarm is a fixed word. This file imports only sibling kernel files.

import { censusAtFloor, effectiveFloor, enrolMin, floorRowFor } from "./assurance.js";
import type { HardwareModel, KeyClass } from "./attest.js";
import { ENROLMENT_REFUSALS } from "./attest.js";
import {
  type AuthorityClass,
  type AuthorityKind,
  type BodyHeader,
  type BodyRefusal,
  type ChainView,
  checkLink,
  checkPlacement,
  checkWindow,
  FLOATING_CLASSES,
  HEADER_FIELDS,
  isBase64Url,
  type KindClass,
  type LinkTarget,
  linkKindOf,
  type Placement,
  readBody,
} from "./body.js";
import { canon, hasHiddenChar } from "./canon.js";
import {
  baselineLockSeconds,
  baselinePass,
  baselineRule,
  CAPS_ALARMS,
  capWindow,
  checkRunFacts,
  countedAs,
  effectiveCaps,
  pastCap,
  type RunFacts,
  signingBursts,
  type UnlockedSignature,
  withinCap,
} from "./caps.js";
import {
  admitDecision,
  assuranceFactsOf,
  baselineView,
  type ChangeWaits,
  changeWaitsView,
  recordFloorOf,
} from "./change-waits.js";

export { admitDecision, assuranceFactsOf, recordFloorOf };

import { classRule, FLOORS, lockSeconds, timing } from "./classes.js";
import { earlyOf, fromLastModified, isNow, MAX_UTC_MS, type Now, type NowQuestion, parseUtcSeconds } from "./clock.js";
import {
  checkEffect,
  EFFECT_REFUSALS,
  type EffectKind,
  passExtendTargetOk,
  quietClassFor,
  readEffect,
} from "./effect.js";
import { ENROL_REFUSALS } from "./enrol.js";
import { checkFreezeRepeat, type FreezeView, freezeClass, freezeInForce, frozenMaySign } from "./freeze.js";
import { judgeCarry, truncateToHead } from "./generation.js";
import {
  BODY_WORDS,
  type BucketFacts,
  type Commitments,
  GENESIS_REFUSALS,
  type GenesisFacts,
  genesisChannels,
  installScope,
  type Person,
  RECOVERY_LOCK_DAYS,
  readGenesis,
  readQuorums,
  verifyGenesis,
} from "./genesis.js";
import {
  a17ReadbackRecord,
  type CarriedDefend,
  carriedChoices,
  carriedQuietRefusal,
  DEFEND_ENABLE_FIELDS,
  type DefendClass,
  type DefendSettingsChange,
  GENESIS_CARRY_REFUSALS,
  type GenesisChoice,
  readDefendChoice,
  readDefendSettingsChange,
} from "./genesiscarry.js";
import { sha256, utf8 } from "./intrinsics.js";
import {
  applyAccept,
  applyConfirm,
  applyCredentialAdd,
  applyCredentialRevoke,
  applyInvite,
  applyRemove,
  applyTrustRestrict,
  censusFacts,
  type EnrolEnv,
  foundRoster,
  INVITE_MAX_MS,
  KEEPER_REFUSALS,
  type KeeperCredential,
  type KeeperResult,
  keeperViews,
  type LifecycleRecord,
  type LifecycleRefusal,
  type Roster,
} from "./keepers.js";
import { type BaselineAccept, readBaselineAccept } from "./kinds/baseline-accept.js";
import { type AppliedCaseDecision, type CaseDecision, readCaseDecision } from "./kinds/case-close.js";
import { type ChainFork, readChainAcknowledge } from "./kinds/chain-acknowledge.js";
import {
  CLUSTER_REFUSALS,
  type ClusterEnrolment,
  MAX_CLUSTERS,
  readClusterEnrol,
  readClusterRekey,
  readClusterUnenrol,
  unenrolCapOk,
  unenrolTarget,
} from "./kinds/cluster.js";
import { DEFEND_OFF, type DefendApplied, type DefendStatus, defendStatus } from "./kinds/defend.js";
import { DEFEND_DEPLOYMENT_WINDOW_MS, readDefendDeployment, validDefendStandDown } from "./kinds/defend-deployment.js";
import { DRILL_REFUSALS, drillRateOk, type EmberDrill, readEmberDrill } from "./kinds/ember-drill.js";
import { type EmberExcept, readEmberExcept } from "./kinds/ember-except.js";
import {
  type AcceptClass,
  type ClassSpec,
  EXCEPTION_MAX_MS,
  EXCEPTION_REFUSALS,
  type ExceptionReasonCode,
  exceptionHashes,
  floorRefusal,
  type PassFinding,
  readAcceptClass,
  readPassExtend,
  readSuppress,
  type Suppress,
  type SuppressTarget,
  suppressMaxMs,
} from "./kinds/exceptions.js";
import { kindSpec, type LockFacts, lockRowFor } from "./kinds/index.js";
import {
  type DecommissionReason,
  type DecommissionStatus,
  decommissionStatus,
  decommissionWindow,
  type InstallDecommission,
  readInstallDecommission,
} from "./kinds/install-decommission.js";
import {
  INSTALL_PARAMS_REFUSALS,
  type InstallParams,
  judgeInstallParams,
  noticeIsOwner,
  type ParamsManifest,
  paramsUntil,
  readInstallParams,
  readParamsManifest,
  STACK_TEMPLATES,
  type StackKey,
  strongerManifest,
} from "./kinds/install-params.js";
import { validMemberDeploymentField } from "./kinds/member-deployment.js";
import {
  type OrderReview,
  orderSubtype,
  readOrder,
  readOrderEnd,
  readOrderReview,
  type StandingOrder,
} from "./kinds/order.js";
import { type PeopleSet, readPeopleSet } from "./kinds/people-set.js";
import {
  PROOF_REFUSALS,
  type ProofOrder,
  type ProofRecords,
  type ProofRefusal,
  type ProofWithdrawReason,
  readProofEnd,
  readProofOrder,
  readProofPublish,
  readProofSeal,
  readProofWithdraw,
} from "./kinds/proof.js";
import {
  ADOPT_WIDENINGS,
  type AdoptBase,
  type AdoptWidening,
  judgeAdopt,
  manifestBytes,
  manifestJson,
  readAdoptBody,
  readDerived,
  trustWidenings,
} from "./kinds/release-adopt.js";
import { readSecretStage, type SecretStage } from "./kinds/secret-stage.js";
import { validStackPolicyDeployment } from "./kinds/stack-policy-deployment.js";
import { readWitnessAck } from "./kinds/witness-ack.js";
import { readWitnessChange, WITNESS_CHANGE_REFUSALS, type WitnessChange } from "./kinds/witness-change.js";
import { CHANNELS_REFUSALS, type Channel, judgeChannels, readWitnessChannels } from "./kinds/witness-channels.js";
import { type AlertTestRoute, readWitnessTest } from "./kinds/witness-test.js";
import { classicalLicenseKeys } from "./license.js";
import {
  builtInLicenseKeys,
  checkLicenseInstall,
  type InstalledLicense,
  type LicenseBinding,
  type LicenseStatus,
  licenseAdmits,
  licenseStatus,
  licenseStatusAtRecord,
} from "./licstate.js";
import { type LockInput, type LockState, lockState, mayWithdraw, vetoCounts } from "./locks.js";
import { isModelTarget, modelAuthorityMatches, modelAuthorityOf } from "./policykeys/model-target.js";
import {
  type ActiveChange,
  type AssuranceFacts,
  checkPolicyExpiry,
  evaluateChange,
  isNeverQuiet,
  POLICY_REFUSALS,
  type PolicyRefusal,
  permanentEmberRetirement,
  policyLicenseNeed,
  type QuietBasis,
  quietBasisOf,
  replayKey,
  valueSha256,
} from "./policykeys.js";
import { projectProofRecords } from "./proof-records.js";
import {
  CONFIGURED_CLASSES,
  type ConfiguredQuorums,
  census,
  checkQuorumSet,
  countQuorum,
  type KeeperView,
  type QuorumCount,
  quorumNeed,
  type Signer,
  type SignerRefusal,
} from "./quorum.js";
import { type AuthorityRecord, checkEnvelope, type KeeperSig, pairedSignature } from "./record.js";
import {
  type Carry,
  foundRegenesis,
  judgeClaimCode,
  judgeClaimGates,
  REGENESIS_REFUSALS,
  type RegenesisRefusal,
  readRegenesis,
  resumeAfterRecovery,
} from "./regenesis.js";
import { SOLO_REFUSALS, soloLockSeconds, soloLocksLengthened, soloNotBefore } from "./solo.js";
import {
  AWAY_KEY,
  awayHoldUntil,
  awayNow,
  countsAsWaiting,
  GUARD_ALARMS,
  pendingCapReached,
  SOLO_GUARD_REFUSALS,
} from "./sologuards.js";
import {
  type CountermandRefusal,
  checkStanddownRepeat,
  countermandRestores,
  judgeCountermand,
  type StanddownKind,
  type StanddownRecord,
  soloWithdrawalUntil,
} from "./standdown.js";
import type { Json } from "./strictjson.js";
import {
  type AdoptedRelease,
  archivedRelease,
  droppedFoldRules,
  FOLD_RULE_TABLE,
  foldRulesKnown,
  type GuardHashes,
  guardsCurrent,
  meetTrust,
  NO_FOLD_RULES,
  ownTrust,
  readTrust,
  resolveTrust,
  TRUST_FILES,
  type TrustDelta,
  type TrustHashes,
  type TrustView,
  trustDelta,
  trustHashes,
} from "./trust.js";
import type { Candidate, HubVersion, MailboxObject, Stray, Tampered, WalkDegraded } from "./walk.js";
import { walkObjects } from "./walk.js";
import {
  ASSERTION_ALARMS,
  ASSERTION_REFUSALS,
  type AssertionRefusal,
  type CounterMark,
  verifyKeeperAssertion,
} from "./webauthn.js";
import {
  type Checkpoint,
  type GenesisWitness,
  genesisWitness,
  namesInstall,
  noticedBy,
  readWitnessBind,
  type SignedCheckpoint,
  verifyCheckpoint,
  WITNESS_SILENT_MS,
  type WitnessBinding,
} from "./witness.js";

// ---------------------------------------------------------------------------------------------------------------
// Refusals and alarms.

const OWN_REFUSALS = [
  "refused_before",
  "replay",
  "envelope_mismatch",
  "genesis_position",
  "kind_not_in_kernel",
  "signer_not_actor",
  "bad_cosig",
  "no_keepers",
  "unknown_target",
  "target_not_pending",
  "not_vetoable",
  "not_author",
  "keeper_of_frozen",
  "standdown_repeat",
  "freeze_repeat",
  "quorum_exceeds_keepers",
  "bad_quorum",
  "license_refused",
  "unlicensed",
  "trust_unknown",
  // release.adopt: the body declares a fold rule this kernel does not know, or drops one already on.
  "rules_unknown",
  "rules_dropped",
] as const;

const BODY_REFUSALS = [
  "bad_body",
  "wrong_ctx",
  "foreign_instance",
  "foreign_account",
  "wrong_generation",
  "wrong_epoch",
  "bad_prev",
  "bad_anchor",
  "link_kind_mismatch",
  "outside_window",
] as const satisfies readonly BodyRefusal[];

const SIGNER_REFUSALS = [
  "not_a_keeper",
  "keeper_not_confirmed",
  "unknown_credential",
  "credential_revoked",
  "credential_distrusted",
  "credential_frozen",
  "subject_excluded",
  "self_approval",
  "same_keeper",
  "below_floor",
] as const satisfies readonly SignerRefusal[];

const COUNTERMAND_REFUSALS = [
  "not_a_standdown",
  "own_standdown",
  "cosigned",
  "already_countermanded",
  "repeat_not_countermandable",
  "window_closed",
] as const satisfies readonly CountermandRefusal[];

export type FoldRefusal =
  | (typeof OWN_REFUSALS)[number]
  | BodyRefusal
  | SignerRefusal
  | CountermandRefusal
  | LifecycleRefusal
  | AssertionRefusal
  | PolicyRefusal
  | (typeof EFFECT_REFUSALS)[number]
  | (typeof REGENESIS_REFUSALS)[number]
  | (typeof SOLO_REFUSALS)[number]
  | (typeof SOLO_GUARD_REFUSALS)[number]
  | (typeof CHANNELS_REFUSALS)[number]
  | (typeof WITNESS_CHANGE_REFUSALS)[number]
  | (typeof DRILL_REFUSALS)[number]
  | (typeof CLUSTER_REFUSALS)[number]
  | (typeof INSTALL_PARAMS_REFUSALS)[number]
  | (typeof GENESIS_CARRY_REFUSALS)[number]
  | (typeof EXCEPTION_REFUSALS)[number]
  | ProofRefusal;

/** The closed list of words a record can be refused with. */
export const FOLD_REFUSALS: readonly FoldRefusal[] = Object.freeze([
  ...new Set<FoldRefusal>([
    ...BODY_REFUSALS,
    ...OWN_REFUSALS,
    ...SIGNER_REFUSALS,
    ...COUNTERMAND_REFUSALS,
    ...KEEPER_REFUSALS,
    ...ENROL_REFUSALS,
    ...ENROLMENT_REFUSALS,
    ...ASSERTION_REFUSALS,
    ...POLICY_REFUSALS,
    ...SOLO_REFUSALS,
    ...SOLO_GUARD_REFUSALS,
    ...EFFECT_REFUSALS,
    ...REGENESIS_REFUSALS,
    ...CHANNELS_REFUSALS,
    ...WITNESS_CHANGE_REFUSALS,
    ...DRILL_REFUSALS,
    ...CLUSTER_REFUSALS,
    ...INSTALL_PARAMS_REFUSALS,
    ...GENESIS_CARRY_REFUSALS,
    ...EXCEPTION_REFUSALS,
    ...PROOF_REFUSALS,
  ]),
]);

export const FOLD_ALARMS = Object.freeze({
  AUTHORITY_UNREAD: "critical",
  AUTHORITY_FLOOD: "critical",
  AUTHORITY_UNFETCHABLE: "critical",
  AUTHORITY_GENESIS_MISMATCH: "critical",
  AUTHORITY_TAMPERED: "critical",
  AUTHORITY_STRAY: "critical",
  AUTHORITY_AWAITING_GENESIS: "medium",
  KEEPER_KEY_CLASS_CHANGED: ASSERTION_ALARMS.key_class_changed.severity,
  KEEPER_KEY_CLONED: ASSERTION_ALARMS.key_cloned.severity,
  CLOCK_SKEW_DECISIVE: "critical",
  AUTHORITY_RECOVERY_PENDING: "critical",
  AUTHORITY_RECOVERY_VETOED: "critical",
  AUTHORITY_RECOVERY_REFUSED: "critical",
  AUTHORITY_RECOVERED: "high",
  RELEASE_NOT_ADOPTED: "high",
  KEEPER_KEY_DISTRUST_PENDING: "medium",
  WITNESS_DISAGREES: "critical",
  WITNESS_SILENT: "high",
  AUTHORITY_SOLO_PENDING: "info",
  AUTHORITY_BELOW_QUORUM: "high",
  AUTHORITY_GENESIS: "info",
  AUTHORITY_NEW_GENERATION: "high",
  KEEPER_SIGNING_BURST: CAPS_ALARMS.KEEPER_SIGNING_BURST,
  AUTHORITY_AWAY: GUARD_ALARMS.AUTHORITY_AWAY,
} as const);
export type FoldAlarmCode = keyof typeof FOLD_ALARMS;

export interface FoldAlarm {
  readonly code: FoldAlarmCode;
  readonly severity: (typeof FOLD_ALARMS)[FoldAlarmCode];
  /** The position concerned, when there is one. */
  readonly seq?: number;
  /** The credential concerned, for a key alarm. */
  readonly credential_id?: string;
  /** Index into `strays` or `tampered`. */
  readonly index?: number;
  /** The clock questions the two readings answered differently. */
  readonly questions?: readonly NowQuestion[];
  /** `AUTHORITY_GENESIS`: every choice genesis carried, as fixed words (genesiscarry.ts GENESIS_CHOICES). */
  readonly carried?: readonly GenesisChoice[];
  /** `AUTHORITY_NEW_GENERATION`: the old generation's head this generation carried policy from. */
  readonly head?: string;
}

// ---------------------------------------------------------------------------------------------------------------
// Inputs and the result.

/** The trust data the fold judges enrolment and licenses against (derives it from the adopted release). */
export interface FoldTrust {
  /** The hardware models this folder holds (its own roots file; empty until a release ships one). */
  readonly models: readonly HardwareModel[];
  /** The release this folder runs, when it knows it: genesis or `release.adopt` naming it means its own trust is
   * adopted. */
  readonly release?: {
    readonly release_sha256: string;
    readonly kernel_sha256: string;
    /** Its guarded code; absent when the folder does not know it, which widens any adoption it predicts. */
    readonly guards?: GuardHashes;
    /** The running release's `params.json` hash, as its launcher verified it in `release.txt`. */
    readonly params_sha256?: string;
  };
  /**
   * Manifests this folder supplies by the sha256 of their exact bytes: derived manifests
   * (`gate/derived/<release_sha256>.json`) and `params.json` files. Bytes that do not hash to their name are ignored.
   */
  readonly manifests?: ReadonlyMap<string, Uint8Array>;
  /**
   * The `params.json` hash of each release whose `release.txt` this folder read, by release hash. The ledger signs the
   * release hash and `release.txt` hashes to it, so the line is as signed as the release. Read last: a hash the
   * adoption signed, or the running release's own, is taken first.
   */
  readonly release_params?: ReadonlyMap<string, string>;
}

export interface FoldInput {
  /** `ListObjectVersions` on the authority bucket with fetched bytes, or null when it could not be listed. */
  readonly hub: readonly HubVersion[] | null;
  /** The mailbox objects with fetched bytes, or null when the mailbox could not be listed. */
  readonly mailbox: readonly MailboxObject[] | null;
  readonly trust: FoldTrust;
  /** The account STS names for this folder's role, or null when not asked. */
  readonly sts_account_id: string | null;
  /** The hub role's commitment tags (genesis and recovery). */
  readonly commitments: Commitments;
  /** The authority bucket the reader listed. */
  readonly bucket: BucketFacts;
  /** The newest Witness checkpoint the reader fetched, or null. */
  readonly checkpoint: SignedCheckpoint | null;
  /** The reader stopped at a cap (versions, mailbox objects or bytes) before it fetched anything: a flood. */
  readonly capped?: boolean;
  /**
   * A last-known-good refold (`src/authority/lkg.ts`): no lock matures and nothing pending applies later than this
   * instant, the time the clean fold this input reproduces was made. Restraint still applies, the license is still
   * judged at `now`, and quiet still ends on `now.late`. Absent in an ordinary fold.
   */
  readonly hold_at?: Now;
  /**
   * The previous generation's listing, read-only: read when this generation's genesis carries the old effective policy
   * by its head hash (generation.ts). Absent or null when there is none or it was not read.
   */
  readonly previous?: FoldInput | null;
  /**
   * The run facts the folder read from the chained run ledger (src/authority/run-facts.ts, caps.ts RunFacts): the
   * first complete run and the proven runs before the first-week window closed. Absent, null or malformed, the
   * first-week baseline never applies and every solo quiet waits its full lock.
   */
  readonly run_facts?: RunFacts | null;
  /**
   * Cross-ledger counter floors (the Defend ledger's highest verified counter per credential). Enforced against any
   * record whose LastModified is at or after the floor's timestamp so cross-ledger counter rollbacks trigger
   * `key_cloned` and distrust the credential without rewriting earlier history.
   */
  readonly counter_floors?: ReadonlyMap<string, CounterMark>;
}

export type DecisionStatus =
  | "pending"
  | "locked"
  | "applied"
  | "vetoed"
  | "withdrawn"
  | "lapsed"
  | "void"
  | "failed"
  | "ended";

export interface DecisionView {
  readonly source: "hub" | "mailbox";
  readonly seq: number | null;
  readonly lm: number;
  readonly body_sha256: string;
  readonly kind: AuthorityKind;
  /** `special` only for a regenesis claim. */
  readonly cls: KindClass;
  readonly author: string;
  readonly subject: string | null;
  /** Keepers counted toward the quorum, in order. */
  readonly counted: readonly string[];
  readonly need: number;
  readonly solo: boolean;
  readonly active_ms: number | null;
  readonly lock_s: number;
  readonly status: DecisionStatus;
  readonly alert_test?: AlertTestRoute;
  readonly effective_at?: number;
  readonly apply_at?: number;
  /** Matured, but held until a Witness checkpoint names it (`signing.notice_hold`). */
  readonly notice_held?: boolean;
  readonly notice_sent?: boolean;
  /**
   * For `vetoed`, when a countermand of the veto could restore it: when that ends, epoch milliseconds. The reader asks
   * its own clock whether that time has passed, on the early reading.
   */
  readonly restorable_until_ms?: number;
  /** For `failed`: why its effect could not apply when it took effect. */
  readonly failed?: FoldRefusal;
  /** For a policy change: when it drops out (its body's `expires`), epoch milliseconds. */
  readonly expires_ms?: number;
  /** When the approved Defend network preparation stops authorizing activation. */
  readonly defend_preparation_expires_ms?: number;
  readonly defend_activation_expires_ms?: number;
  /** For a `pass.extend`: the pass it names (by body hash) and the one finding it lets through. */
  readonly extension?: { readonly pass: string; readonly finding_id: string };
  /** For a `people.set` that makes a viewer: who, so a waiting one can be shown and mailed before it applies. */
  readonly reader?: PeopleSet;
}

/** One applied `defend.order`. */
export interface DefendOrderView {
  readonly seq: number | null;
  readonly body_sha256: string;
  readonly author: string;
  /** When it took effect (after its lock), epoch milliseconds. */
  readonly effective_at: number;
  readonly order: StandingOrder;
  /** Each applied `defend.order_review` of this order (a keeper opened its rehearsal report), in fold order. */
  readonly reviews: readonly DefendOrderReview[];
}

export interface DefendOrderReview {
  readonly seq: number | null;
  readonly author: string;
  /** When it took effect (at once), epoch milliseconds. */
  readonly effective_at: number;
  readonly report: OrderReview["report"];
}

/** One suppression or class acceptance in force. Positions, hashes, rule ids and fact tokens; never prose. */
export interface ExceptionView {
  readonly seq: number;
  readonly kind: "suppress" | "accept_class";
  readonly body_sha256: string;
  readonly cls: "quiet" | "quiet.narrow";
  readonly author: string;
  /** Keepers counted toward its quorum, in order. */
  readonly signers: readonly string[];
  /** When it took effect, epoch milliseconds. */
  readonly effective_at: number | null;
  readonly expires_ms: number;
  readonly target?: SuppressTarget;
  /** The closed reason word a suppression names; absent on an older record. */
  readonly reason_code?: ExceptionReasonCode;
  readonly accept?: ClassSpec;
  /** The signed ceiling plus one per finding its applied extensions name outside its basis. */
  readonly ceiling: number;
  /** Basis finding ids, then each extended finding once. */
  readonly quiets: readonly string[];
  readonly basis_run_id: string;
}

/** An applied `pass.extend`: the pass it raises (by position) and the one finding it lets through. */
export interface PassExtensionView {
  readonly seq: number;
  readonly target_seq: number;
  readonly target_kind: "accept_class" | "policy.change";
  readonly finding: PassFinding;
}

export interface RefusedView {
  readonly source: "hub" | "mailbox";
  readonly seq: number | null;
  readonly lm: number;
  readonly body_sha256: string;
  readonly kind: AuthorityKind | null;
  readonly reason: FoldRefusal;
}

export interface FreezeState {
  readonly credential_id: string;
  readonly owner: string;
  readonly by: string;
  readonly lm: number;
  readonly lifted_at: number | null;
  readonly in_force: boolean;
}

export interface StanddownView {
  /** The census at signing determines durability even if the roster changes later. */
  readonly solo: boolean;
  readonly withdrawals: readonly number[];
  readonly kind: StanddownKind;
  readonly author: string;
  readonly lm: number;
  readonly body_sha256: string;
  readonly cosigned: boolean;
  readonly countermanded_at: number | null;
  readonly countermandable: boolean;
  /** `defend.order_end` only: the body hash of the order it ends. */
  readonly order?: string;
}

/**
 * What the resilience kinds have made effective. The Witness, the courier and the cluster reader act on these; the
 * kernel only says which records took effect.
 */
type AppliedEmber<T> = T & { readonly by: string; readonly effective_at: number };

export interface WitnessRecords {
  /** The effective `witness.channels` set: genesis's, or the newest applied record's; null when neither. */
  readonly channels: readonly Channel[] | null;
  /** The newest applied `witness.change`, or null. */
  readonly change: WitnessChange | null;
  /** Every cluster enrolled now, in enrolment order. */
  readonly clusters: readonly ClusterEnrolment[];
  /** Every applied `ember.drill`. */
  readonly drills: readonly AppliedEmber<EmberDrill>[];
  /** Every applied `ember.except`; the Witness judges each one's expiry. */
  readonly exceptions: readonly AppliedEmber<EmberExcept>[];
  /** Every fork an applied `chain.acknowledge` named. */
  readonly acknowledged_forks: readonly ChainFork[];
}

/** One applied `secret.stage`, by fingerprint, with the record that staged it. Never the value. */
export interface StagedSecretView extends SecretStage {
  readonly by: string;
}

/** What `secret.stage` has made effective: every applied stage, in ledger order. A reader picks one by fingerprint. */
export interface SecretRecords {
  readonly stages: readonly StagedSecretView[];
}

/** One keeper parameter's signed value. */
export interface InstallParamValue {
  readonly stack: StackKey;
  readonly name: string;
  readonly value_sha256: string;
  /** The `install.params` record that set it, or null for genesis's snapshot or a value that reverted at its end. */
  readonly by: string | null;
  /** When the value stops being in force and reverts (a time-boxed or expiring change), epoch milliseconds. */
  readonly until_ms: number | null;
  /** The clear value, when the signing record carried one hashing to it; null otherwise. The gate carries it forward. */
  readonly shown: string | null;
  /** When an expiring change lapsed and returned this parameter to its earlier value, epoch milliseconds. */
  readonly reverted_at_ms?: number;
}

/** One `install.decommission` not refused, vetoed or withdrawn. */
export interface DecommissionView {
  readonly body_sha256: string;
  readonly seq: number | null;
  readonly release_sha256: string;
  readonly stack_targets?: InstallDecommission["stack_targets"];
  readonly stack_digest?: string;
  readonly reason: DecommissionReason;
  readonly status: DecommissionStatus;
  /** The window it is in force, once it took effect. */
  readonly from_ms: number | null;
  readonly until_ms: number | null;
  /** When the signed removal takes (or took) effect, once the decision has a time: the end of its wait. A view field, not a signed format. */
  readonly effective_at_ms: number | null;
}

/** What the distribution kinds have made effective. The gate, the launcher and the scanner act on these. */
export interface InstallRecords {
  /** Every keeper parameter the ledger has signed a value for, at `now`. */
  readonly params: readonly InstallParamValue[];
  readonly decommissions: readonly DecommissionView[];
  /** Why the newest distribution-form adoption waits its widening floor row (`root.long`), by body hash. */
  readonly adopt_widens: Readonly<Record<string, readonly AdoptWidening[]>>;
  /**
   * Every adoption in a lane: genesis's release first, effective at position 0, then the effective ones in the order the
   * fold applied them, so the last is the adopted release, then the active ones in ledger order. No time says that order:
   * a locked adoption is applied a settle window after its `effective_at`, an unlocked one at once. The gate, the Witness
   * and the console decide what may run from these lanes and nothing else.
   */
  readonly adoptions: readonly AdoptionView[];
  /** The releases each `install.params` record is judged by, refused records included, in the order they were read. */
  readonly settings: readonly SettingReleases[];
}

/** The two releases whose `params.json` judge one `install.params`, by release hash; null for one it does not name. */
export interface SettingReleases {
  readonly named: string | null;
  /** The release adopted at the record's position. */
  readonly in_force: string | null;
}

/**
 * One `release.adopt` in a lane. `active`: the quorum has signed, nobody vetoed, and its lock (or a notice hold) still
 * runs; only a same-powers scanner move may act on it. `effective`: it took effect. A pending, vetoed, withdrawn,
 * lapsed or failed adoption is in neither lane and is not listed.
 */
export interface AdoptionView {
  /** The record's body hash; null for genesis, which adopts the release it names at position 0. */
  readonly body_sha256: string | null;
  /** Ledger position: 0 for genesis, null for an adoption from the mailbox not yet drained. */
  readonly seq: number | null;
  readonly version: string;
  readonly release_sha256: string;
  /** The release's own sequence (`release.txt`), null for the authority form, which carries none. */
  readonly release_seq: number | null;
  readonly rollback: boolean;
  readonly below_floor: boolean;
  readonly lane: "active" | "effective";
  readonly active_ms: number | null;
  readonly effective_at: number | null;
}

export interface InstallFacts {
  readonly instance_id: string;
  readonly hub_account_id: string;
  readonly generation: number;
  readonly signing_rp_id: string;
  readonly signing_origin: string;
  readonly genesis_hash: string;
  /** sha256 of position 0's body: the name the notary stores genesis's channel opening under (notary/opening.ts). */
  readonly genesis_body_sha256?: string;
  /** Position 0's LastModified: the policy genesis carried is in force from here (run/event-policy.ts). */
  readonly genesis_lm?: number;
}

export type FoldDegraded = WalkDegraded | "genesis_mismatch";

/** Why a fold is degraded, in closed words: the walk's, the tag's, or position 0's (genesis.ts GENESIS_REFUSALS). */
export const FOLD_DEGRADED_CAUSES = Object.freeze([
  "hub_unread",
  "mailbox_unread",
  "flood",
  "unfetchable",
  "commitment_unread",
  ...GENESIS_REFUSALS,
  "genesis_window",
  "genesis_envelope",
  "genesis_not_at_zero",
  "genesis_absent",
  // Genesis declared a fold rule this kernel does not know: it cannot found the install here.
  "rules_unknown",
] as const);
export type FoldDegradedCause = (typeof FOLD_DEGRADED_CAUSES)[number];

export interface TrustState {
  readonly adopted: AdoptedRelease | null;
  readonly own: TrustHashes | null;
  /** This folder's trust and kernel are the adopted ones. */
  readonly current: boolean;
  /** From the adopted files to this folder's own; null when the adopted files are not held here. */
  readonly delta: TrustDelta | null;
  readonly distrust_pending: readonly string[];
}

export interface RemovalProjection {
  readonly computed_ms: number;
  readonly effective_ms: number | null;
  readonly conditions: readonly ("Witness hold" | "Away mode" | "Release floor" | "Interference")[];
}

export interface RemovalReview {
  readonly solo: RemovalProjection;
  readonly current: RemovalProjection;
  readonly approvals: Readonly<Record<string, RemovalProjection>>;
}

export interface FoldState {
  readonly status: "awaiting_genesis" | "folded";
  /** What genesis signed, when it verified. */
  readonly genesis: GenesisFacts | null;
  /** The bound Witness: carried by genesis, or once `witness.bind` took effect. */
  readonly witness: WitnessBinding | null;
  /** How genesis stands with the Witness (witness.ts `genesisWitness`); `waiting` in a degraded fold. */
  readonly genesis_witness: GenesisWitness;
  /**
   * A Defend choice genesis carried (5), null when none or in a degraded fold. `effective` once the Witness has read
   * genesis back (`genesis_witness` is not `waiting`); A17 still deploys no write path until the founder's own
   * terminal readback (genesiscarry.ts `a17Proceed`).
   *
   * Also `effective` once the A17 readback record for this genesis is on the hub role (`a17_readback`), so the launch release,
   * which has no Witness, can turn a genesis Defend choice on.
   */
  readonly genesis_defend: { readonly classes: readonly DefendClass[]; readonly effective: boolean } | null;
  /** The A17 readback record on the hub role is this genesis's (genesiscarry.ts `a17ReadbackRecord`). */
  readonly a17_readback: boolean;
  /**
   * Whether Defend is on, its effective configuration, what turned it off and what is waiting to turn it on
   * (kinds/defend.ts). Read through defend-on.ts; nobody counts Defend records on their own.
   */
  readonly defend: DefendStatus;
  /**
   * Every applied `defend.order` (subtype `night_watch`), in the order they took effect, with what it signed. Whether
   * one is in force now (Defend on, not ended by a standing `defend.order_end`, before its expiry) is
   * verifier/authority.ts `ordersInForce`, the one reading the verifier and the console share.
   */
  readonly defend_orders: readonly DefendOrderView[];
  /** Every applied policy change per key, in fold order (what a new generation carries: generation.ts). */
  readonly policy_changes: Readonly<Record<string, readonly ActiveChange[]>>;
  /**
   * Where each entry of `policy_changes` came from, index for index: the `body_sha256` of the `policy.change` that
   * made it, or null for a change genesis carried (the console's "why is it this value").
   */
  readonly policy_by: Readonly<Record<string, readonly (string | null)[]>>;
  /**
   * Every applied suppression and class acceptance still in force at `now` (late reading), in fold order, each with
   * its ceiling raised by its applied extensions. Empty in a degraded fold: detection goes loud.
   */
  readonly exceptions: readonly ExceptionView[];
  /** For each pass still in force, the newest applied `pass.extend` of each finding outside its basis, in fold order. */
  readonly pass_extensions: readonly PassExtensionView[];
  /** The old generation's head this generation's genesis carried policy from, verified; null when none. */
  readonly carried_head: string | null;
  /**
   * A regenesis took effect in this generation and Defend stands paused by it: a `defend.resume` after it waits the
   * after-recovery row (regenesis.ts `resumeAfterRecovery`).
   */
  readonly defend_paused_by_recovery: boolean;
  readonly notice_hold: boolean;
  readonly recovery_lock_days: number;
  /** The recovery commitment the chain has signed, or null. */
  readonly recovery_commitment: string | null;
  /** Release adoption: what the ledger adopted, this folder's own trust, and the delta between them. */
  readonly trust: TrustState;
  /** Terms for reviewing a new adoption in authority form, from the current signed policy and release floors. */
  readonly adoption_review?: {
    readonly lock_s: number;
    readonly quorum: number;
    readonly keepers: number;
    readonly solo: boolean;
  };
  /** The removal wait from the current release floors and signed terms, indexed by approver count. */
  readonly removal_review?: RemovalReview;
  /** What a `policy.change` signed now would wait, by the same lock rule its record will meet (change-waits.ts). */
  readonly change_waits?: ChangeWaits;
  readonly degraded: FoldDegraded | null;
  /** The closed word behind `degraded` (FOLD_DEGRADED_CAUSES); null when not degraded. Not part of `stateText`. */
  readonly degraded_cause?: FoldDegradedCause | null;
  readonly install: InstallFacts | null;
  readonly epoch: number;
  readonly epoch_root: string | null;
  readonly head: LinkTarget | null;
  /**
   * The hash of every accepted hub record by seq, on the chain this fold walked to `head`. A reader holding an anchor
   * it recorded earlier checks the chain passes through it (a longer fork does not).
   */
  readonly chain: ReadonlyMap<number, string>;
  readonly roster: Roster;
  /**
   * Who may read the console without signing: genesis's `people`, then each applied `people.set` in fold order
   * (`viewer` adds or renames, `none` removes). A regenesis empties it. Never a signer.
   */
  readonly people: readonly Person[];
  /**
   * For each reader in `people` a `people.set` made, the record that made them (genesis's readers have none), so the
   * install gate can read the address the notary stored for that record and prove it against its `email_hmac`.
   */
  readonly people_records?: readonly { readonly email_hmac: string; readonly body_sha256: string }[];
  readonly quorums: ConfiguredQuorums;
  readonly decisions: readonly DecisionView[];
  /**
   * Credential id -> `created` of the newest accepted record whose signature (sig or cosig) the fold verified with that
   * credential, every signed kind alike. Genesis, regenesis and keeper.accept carry no signature, so they credit none.
   */
  readonly signed_at: ReadonlyMap<string, string>;
  readonly refused: readonly RefusedView[];
  readonly freezes: readonly FreezeState[];
  readonly standdowns: readonly StanddownView[];
  readonly licenses: readonly InstalledLicense[];
  readonly license: LicenseStatus;
  /** Every policy key some applied change touched, at `now` (a quiet change that expired has dropped out). */
  readonly policy: Readonly<Record<string, Json>>;
  readonly strays: readonly Stray[];
  readonly tampered: readonly Tampered[];
  readonly mailbox_seen: number;
  readonly alarms: readonly FoldAlarm[];
  /** Records waiting out a solo lock (the `authority_solo_locks_pending` count). */
  readonly solo_pending: number;
  /**
   * The first-week baseline window the run facts proved, with whether it is open at `now` (its end not yet reached at
   * the late reading) and the lock a passing solo quiet waits. Absent when unproven.
   */
  readonly baseline?: {
    readonly from_ms: number;
    readonly until_ms: number;
    readonly open: boolean;
    readonly lock_s: number;
  };
  readonly witness_records: WitnessRecords;
  readonly install_records: InstallRecords;
  /** Every applied case.close and case.downgrade, in the order they took effect. */
  readonly case_records: { readonly decisions: readonly AppliedCaseDecision[] };
  /**
   * Every applied `proof.order` with when a `proof.end` ended it and the statement a `proof.seal` bound, and every
   * applied `proof.publish` with when a `proof.withdraw` took it back. Empty in a degraded fold and before genesis.
   */
  readonly proof_records: ProofRecords;
  readonly intel_records: IntelRecords;
  readonly secret_records: SecretRecords;
}

/** The intelligence kinds' effects. */
export interface IntelRecords {
  /** Every applied `baseline.accept`, in ledger order; the learn step judges each one's 400 days. */
  readonly baseline_accepts: readonly BaselineAccept[];
}

// ---------------------------------------------------------------------------------------------------------------
// Small readers.

type JsonObject = { readonly [key: string]: Json };

const HEX = "0123456789abcdef";
const SHA256_HEX = /^[0-9a-f]{64}$/;
const HEADER: ReadonlySet<string> = new Set(HEADER_FIELDS);
const FREEZE_REASONS: ReadonlySet<string> = new Set(["lost", "stolen", "suspect"]);
const MAX_REASON_CHARS = 200;
const S = 1000;
const DAY_MS = 86_400_000;
/** The signed cut and commitment for replay, from the old generation's own position zero. */
export function previousGenesis(prev: FoldInput): Pick<GenesisFacts, "commitment" | "carry"> | null {
  const w = walkObjects(prev.hub, [], false);
  const g0 = w.hub.find((c) => c.seq === 0);
  if (g0 === undefined) return null;
  const g = readGenesis(g0.record.body_c14n);
  return g.ok ? g.facts : null;
}

/** The status every change genesis carried holds: applied at position 0. */
const GENESIS_APPLIED = Object.freeze({ status: "applied" as const });

function hexOf(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += HEX.charAt(b >> 4) + HEX.charAt(b & 15);
  return out;
}

function textSha256(text: string): string {
  return hexOf(sha256(utf8(text)));
}

function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** The body's own fields beside the header are exactly `required`, plus any of `optional`. */
function ownFields(body: JsonObject, required: readonly string[], optional: readonly string[] = []): boolean {
  for (const f of required) if (!Object.hasOwn(body, f)) return false;
  for (const k of Object.keys(body)) {
    if (HEADER.has(k) || required.includes(k) || optional.includes(k)) continue;
    return false;
  }
  return true;
}

function isText(v: unknown, max: number): v is string {
  if (typeof v !== "string" || hasHiddenChar(v)) return false;
  let chars = 0;
  for (const _ of v) {
    chars += 1;
    if (chars > max) return false;
  }
  return chars >= 1;
}

interface Ref {
  readonly seq: number;
  readonly body_sha256: string;
}

// RefFields: `ref {seq, body_sha256}` and `ref_body_c14n`, whose hash must be the one named.
export function readRef(body: JsonObject): Ref | null {
  const { ref, ref_body_c14n } = body;
  if (!isObject(ref) || typeof ref_body_c14n !== "string") return null;
  const keys = Object.keys(ref);
  if (keys.length !== 2 || !Object.hasOwn(ref, "seq") || !Object.hasOwn(ref, "body_sha256")) return null;
  const { seq, body_sha256 } = ref;
  if (typeof seq !== "number" || !Number.isSafeInteger(seq) || seq < 0) return null;
  if (typeof body_sha256 !== "string" || !SHA256_HEX.test(body_sha256)) return null;
  if (textSha256(ref_body_c14n) !== body_sha256) return null;
  return { seq, body_sha256 };
}

// A whole-second Now at a record's LastModified, never later than the folder's own early reading: a judgement made
// at a position is the state the record was written into, and a clock forged backward cannot bring power forward.
function nowAt(lm: number, now: Now): Now {
  const t = Math.min(Math.floor(lm / S) * S, now.early);
  return { early: t, late: t };
}

// ---------------------------------------------------------------------------------------------------------------
// The fold's working state. Everything below lives inside one call; nothing is kept between calls.

interface Decision {
  readonly idx: number;
  readonly source: "hub" | "mailbox";
  readonly seq: number | null;
  readonly lm: number;
  readonly body_c14n: string;
  readonly body_sha256: string;
  readonly header: BodyHeader;
  readonly body: JsonObject;
  readonly record: AuthorityRecord;
  readonly kind: AuthorityKind;
  readonly cls: KindClass;
  /** sha256 of the stored bytes for a hub record; empty for the mailbox. */
  readonly hash: string;
  readonly author: string;
  readonly author_credential: string;
  readonly subject: string | null;
  readonly frozen_may_sign: boolean;
  readonly facts: LockFacts;
  /** Credential ids the record revokes (for the veto rule). */
  readonly revokes: readonly string[];
  readonly payload: Payload;
  signers: Signer[];
  count: QuorumCount;
  active_ms: number | null;
  lock_s: number;
  vetoes: number[];
  withdrawals: number[];
  not_before_ms: number | undefined;
  status: "open" | "applied" | "failed" | "ended";
  effective_at: number | undefined;
  failed: FoldRefusal | undefined;
  /** Set when the record took one of its author's unlocked slots (caps.ts): what it counted as, and when. */
  counted?: { readonly kind: "quiet_narrow" | "authority"; readonly at_ms: number };
  /**
   * A regenesis claim only: what the hub tag or the Witness checkpoint refuse it with at this fold while it waits
   * (regenesis.ts judgeClaimGates). The claim keeps its place and its decision; the view lists it refused.
   */
  gate?: RegenesisRefusal;
  /**
   * The fold rules the adopted release at this record's position declared (trust.ts), stamped at classification so
   * a later adoption cannot change a waiting record's rules. Absent names none.
   */
  rules?: readonly string[];
}

type LockPreview = Pick<Decision, "kind" | "cls" | "lm" | "facts"> & {
  readonly header: Pick<BodyHeader, "hub_account_id">;
};

type Payload =
  | { readonly kind: "none" }
  | { readonly kind: "quorum"; readonly quorums: ConfiguredQuorums }
  | { readonly kind: "license"; readonly text: string }
  | { readonly kind: "policy"; readonly key: string; readonly change: ActiveChange }
  | { readonly kind: "freeze"; readonly credential_id: string; readonly owner: string }
  | { readonly kind: "witness"; readonly binding: WitnessBinding }
  | {
      readonly kind: "recovery";
      readonly lock_days: number;
      /** A new signed recovery commitment, null to clear it; absent leaves it as it was. */
      readonly commitment?: string | null;
    }
  | { readonly kind: "regenesis"; readonly commitment: string; readonly carry: Carry }
  | {
      readonly kind: "adopt";
      readonly release: AdoptedRelease;
      readonly base: AdoptBaseFacts;
      /** Why an adoption waits its widening floor row (`root.long`); the authority form always names `not_comparable`. */
      readonly widens: readonly AdoptWidening[];
      readonly rollback: boolean;
      readonly below_floor: boolean;
    }
  | { readonly kind: "params"; readonly params: InstallParams; readonly time_boxed: boolean }
  | { readonly kind: "decommission"; readonly decommission: InstallDecommission }
  | { readonly kind: "witness_change"; readonly change: WitnessChange }
  | { readonly kind: "alert_test"; readonly route: AlertTestRoute }
  | { readonly kind: "channels"; readonly channels: readonly Channel[] }
  | { readonly kind: "stage"; readonly stage: SecretStage }
  | { readonly kind: "cluster_enrol"; readonly enrolment: ClusterEnrolment }
  | { readonly kind: "cluster_rekey"; readonly uid: string; readonly sign_key_arn: string; readonly spki: string }
  | { readonly kind: "cluster_unenrol"; readonly uids: readonly string[] }
  | { readonly kind: "drill"; readonly drill: EmberDrill }
  | { readonly kind: "except"; readonly except: EmberExcept }
  | { readonly kind: "baseline_accept"; readonly accept: BaselineAccept }
  | { readonly kind: "chain_ack"; readonly fork: ChainFork }
  | { readonly kind: "case_decision"; readonly decision: CaseDecision }
  | { readonly kind: "people"; readonly set: PeopleSet }
  | { readonly kind: "suppress"; readonly suppress: Suppress; readonly quiet: QuietBasis }
  | { readonly kind: "accept_class"; readonly accept: AcceptClass; readonly quiet: QuietBasis }
  | { readonly kind: "pass_extend"; readonly target: string; readonly finding: PassFinding }
  | { readonly kind: "revoke"; readonly target: string }
  | { readonly kind: "defend_prepare"; readonly expires_ms: number }
  | {
      readonly kind: "defend_enable";
      readonly defend: CarriedDefend;
      readonly staged?: true;
      readonly activation_expires_ms?: number;
    }
  | { readonly kind: "defend_settings"; readonly change: DefendSettingsChange }
  | { readonly kind: "defend_order"; readonly order: StandingOrder }
  | { readonly kind: "order_end"; readonly order: string }
  | { readonly kind: "order_review"; readonly order: string; readonly review: OrderReview }
  | { readonly kind: "proof_order"; readonly order: ProofOrder }
  | { readonly kind: "proof_seal"; readonly order: string; readonly statement_sha256: string }
  | {
      readonly kind: "proof_publish";
      readonly seal: string;
      readonly order: string;
      readonly statement_sha256: string;
      readonly level: "public" | "shared";
    }
  | { readonly kind: "proof_end"; readonly order: string }
  | { readonly kind: "proof_withdraw"; readonly publish: string; readonly reason: ProofWithdrawReason };

/** The quiet basis a decision signed (a suppression, an accepted class or a quieting change), or null. */
function quietOfPayload(p: Payload): QuietBasis | null {
  if (p.kind === "suppress" || p.kind === "accept_class") return p.quiet;
  if (p.kind === "policy") return p.change.quiet ?? null;
  return null;
}

/** Whether what a decision quiets reaches CRITICAL by its own signed severity. */
function quietsCritical(p: Payload): boolean {
  if (p.kind === "suppress") return p.suppress.target.max_severity === "critical";
  if (p.kind === "accept_class") return p.accept.class.max_severity === "critical";
  return false;
}

/** What an applied adoption leaves for judging the next one: hashes, never parsed manifests. */
interface AdoptBaseFacts {
  readonly version: string;
  readonly release_sha256: string;
  readonly seq: number | null;
  readonly trust_paths: Readonly<Record<string, string | null>> | null;
  readonly derived_sha256: string | null;
  readonly params_sha256: string | null;
}

interface Standdown {
  readonly solo: boolean;
  readonly withdrawals: number[];
  readonly kind: StanddownKind;
  readonly cls: AuthorityClass;
  readonly author: string;
  readonly lm: number;
  readonly body_sha256: string;
  readonly cosigned: boolean;
  readonly repeat_of_countermanded: boolean;
  readonly target: string;
  readonly veto_of: Decision | null;
  freeze_of: FreezeRec | null;
  countermanded_at: number | null;
}

interface FreezeRec {
  readonly credential_id: string;
  readonly owner: string;
  readonly by: string;
  readonly lm: number;
  lifted_at: number | null;
}

type Fail = { readonly ok: false; readonly reason: FoldRefusal };

function fail(reason: FoldRefusal): Fail {
  return { ok: false, reason };
}

type Done = true;
const DONE: Done = true;

function sameSig(a: KeeperSig | undefined, b: KeeperSig | undefined): boolean {
  if (a === undefined || b === undefined) return a === b;
  return (
    a.credential_id === b.credential_id &&
    a.authenticator_data === b.authenticator_data &&
    a.client_data_json === b.client_data_json &&
    a.signature === b.signature &&
    a.ml_dsa_87_v1 === b.ml_dsa_87_v1
  );
}

// readBody admits only AUTHORITY_KINDS. The classifier refuses any kind without a rule.

// ---------------------------------------------------------------------------------------------------------------
// The fold.

export interface FoldHooks {
  readonly accepted?: (candidate: Candidate) => void;
  readonly check?: () => void;
}

/** Folds the listed ledger and mailbox into authority state at `now`. */
export function fold(input: FoldInput, now: Now, hooks?: FoldHooks): FoldState {
  if (!isNow(now)) throw new RangeError("not a well-formed Now");
  if (input.hold_at !== undefined && !isNow(input.hold_at)) throw new RangeError("not a well-formed hold_at");
  if (input.counter_floors !== undefined) {
    for (const floor of input.counter_floors.values()) {
      if (
        !Number.isSafeInteger(floor.last_counter) ||
        floor.last_counter < 0 ||
        floor.last_counter > 0xffff_ffff ||
        !Number.isSafeInteger(floor.last_counter_at) ||
        floor.last_counter_at < 0
      ) {
        throw new RangeError("counter floor must hold a 32-bit count and a time");
      }
    }
  }
  const walk = walkObjects(input.hub, input.mailbox, input.capped === true);
  // The run facts, exactly as the kernel takes them; anything else is absent and the stricter rule holds.
  const runFacts = checkRunFacts(input.run_facts ?? null);
  // Maturity reads `cap`: `now` in an ordinary fold, never later than `hold_at` in a last-known-good refold.
  const holding = input.hold_at !== undefined;
  const hold = input.hold_at;
  const cap: Now =
    hold === undefined
      ? now
      : { early: Math.min(hold.early, now.early), late: Math.min(Math.max(hold.late, hold.early), now.late) };
  // Trust: this release's own files, the release the ledger adopted, and the meet of the two until they agree.
  const own = ownTrust(input.trust.models);
  const ownHashes = trustHashes(own);
  const ownView = readTrust(own);
  let adopted: AdoptedRelease | null = null;
  let effective: { view: TrustView | null; distrust: readonly string[]; held: boolean } = {
    view: ownView,
    distrust: [],
    held: true,
  };
  // Every release the ledger has adopted: a `witness.change` may name any of them (a rollback names an older one).
  const adoptedReleases = new Set<string>();
  const adopt = (r: AdoptedRelease): void => {
    adopted = r;
    adoptedReleases.add(r.release_sha256);
    const same = r.trust !== null && ownHashes !== null && TRUST_FILES.every((f) => r.trust?.[f] === ownHashes[f]);
    const set = r.trust === null || same ? null : resolveTrust(r.trust, own);
    if (same) effective = { view: ownView, distrust: [], held: true };
    else if (set === null) effective = { view: ownView, distrust: [], held: false };
    else {
      const m = meetTrust(set, own);
      effective =
        m === null
          ? { view: ownView, distrust: [], held: true }
          : { view: m.view, distrust: m.distrust_pending, held: true };
    }
  };
  // Distribution: what the adopted release leaves for judging the next adoption, every adopted release's signed
  // params.json hash, and each keeper parameter's signed value.
  let adoptBase: AdoptBaseFacts | null = null;
  /** Every adoption that took effect, in the order it was applied. */
  const appliedAdoptions = new Set<Decision>();
  const settings: (SettingReleases & { readonly e: Entry })[] = [];
  const releaseParams = new Map<string, string>();
  interface SignedParam {
    readonly stack: StackKey;
    readonly name: string;
    value: string;
    before: string;
    by: string | null;
    until: number | null;
    /** The clear forms of `value` and `before`, where a signed record carried them. */
    shown: string | null;
    before_shown: string | null;
  }
  const signedParams = new Map<string, SignedParam>();
  const paramId = (stack: string, name: string): string => `${stack} ${name}`;
  // The value the ledger has signed for a parameter at `t`: a time-boxed or expiring value has reverted to its
  // `before` once its time has run out.
  const signedParamAt = (stack: string, name: string, t: number, proposal?: InstallParams): string | null => {
    const p = signedParams.get(paramId(stack, name));
    if (p === undefined) return null;
    // A permanent single-setting approval may repeat the original transition. The writer verifies
    // the gate-issued nonce for the preceding refusal before it admits that signature.
    const change = proposal?.changes.length === 1 && proposal.expires_ms === null ? proposal.changes[0] : null;
    if (change?.stack === stack && change.name === name && p.by && p.until === null && change.after_sha256 === p.value)
      return p.before;
    return p.until !== null && t >= p.until ? p.before : p.value;
  };
  const signedShownAt = (p: SignedParam, t: number): string | null =>
    p.until !== null && t >= p.until ? p.before_shown : p.shown;
  const keysNow = () => {
    const keys = effective.view?.license_keys ?? builtInLicenseKeys();
    return !effective.held && (adopted as AdoptedRelease | null)?.trust != null ? classicalLicenseKeys(keys) : keys;
  };
  const alarms: FoldAlarm[] = [];
  const alarm = (code: FoldAlarmCode, extra: Omit<FoldAlarm, "code" | "severity"> = {}): void => {
    alarms.push(Object.freeze({ code, severity: FOLD_ALARMS[code], ...extra }));
  };
  for (const [index, t] of walk.tampered.entries()) {
    const m = /^r\/(\d{12})\.json$/.exec(t.key);
    alarm("AUTHORITY_TAMPERED", m === null ? { index } : { index, seq: Number(m[1]) });
  }
  for (let index = 0; index < walk.strays.length; index += 1) alarm("AUTHORITY_STRAY", { index });

  let degraded: FoldDegraded | null = walk.degraded;
  let degradedCause: FoldDegradedCause | null =
    walk.degraded === "unread"
      ? input.hub === null || !Array.isArray(input.hub)
        ? "hub_unread"
        : "mailbox_unread"
      : walk.degraded;
  if (walk.degraded === "unread") alarm("AUTHORITY_UNREAD");
  if (walk.degraded === "flood") alarm("AUTHORITY_FLOOD");
  if (walk.degraded === "unfetchable") {
    alarm("AUTHORITY_UNFETCHABLE", walk.unfetchable_seq === null ? {} : { seq: walk.unfetchable_seq });
  }

  // State.
  let roster: Roster = Object.freeze({
    keepers: Object.freeze([]),
    invites: Object.freeze([]),
    tombstoned_ids: Object.freeze([]),
    tombstoned_spkis: Object.freeze([]),
    deny_aaguids: Object.freeze([]),
  });
  let quorums: ConfiguredQuorums = Object.freeze({ quiet: 1, access: 1, root: 1, defend: 1 });
  let install: InstallFacts | null = null;
  let genesisDefendLicensed = false;
  let genesisFacts: GenesisFacts | null = null;
  let witness: WitnessBinding | null = null;
  let witnessCarried = false;
  let carriedHead: string | null = null;
  let recoveredByRegenesis = false;
  let noticeHold = false;
  let recoveryLockDays = 7;
  /** The recovery commitment the chain has signed (genesis or a matured recovery.set); burned by a regenesis. */
  let signedRecovery: string | null = null;
  let epoch = 1;
  const usedCodes = new Set<string>();
  let placement: Placement | null = null;
  let last: LinkTarget | null = null;
  const acceptedBySeq = new Map<number, string>();
  const acceptedBodies = new Map<string, "hub" | "mailbox">();
  const signedAt = new Map<string, string>();
  const acceptedMeta = new Map<
    string,
    { readonly cls: KindClass; readonly sig?: KeeperSig; readonly cosig?: KeeperSig }
  >();
  const refusedBodies = new Set<string>();
  const refused: RefusedView[] = [];
  const decisions: Decision[] = [];
  const decisionByBody = new Map<string, Decision>();
  const standdowns: Standdown[] = [];
  const standdownByBody = new Map<string, Standdown>();
  const freezes: FreezeRec[] = [];
  const installed: InstalledLicense[] = [];
  // When each record that dropped the census from two or more to one took effect (solo.ts).
  const censusDrops: number[] = [];
  // A change genesis carried is applied at position 0 and has no decision of its own.
  const policyChanges = new Map<
    string,
    { readonly d: { readonly status: Decision["status"] }; readonly change: ActiveChange }[]
  >();
  let mailboxSeen = 0;
  // The resilience kinds' effects (WitnessRecords).
  let channels: readonly Channel[] | null = null;
  let witnessChange: WitnessChange | null = null;
  /** Enrolments by kube-system UID; `unenrolled_by` is the stand-down that ended one, which a countermand undoes. */
  const clusters = new Map<string, { enrolment: ClusterEnrolment; unenrolled_by: string | null }>();
  const drills: AppliedEmber<EmberDrill>[] = [];
  const stages: StagedSecretView[] = [];
  const exceptions: AppliedEmber<EmberExcept>[] = [];
  const baselineAccepts: BaselineAccept[] = [];
  const acknowledged: ChainFork[] = [];
  // Applied case.close and case.downgrade records, each with when it took effect.
  const caseDecisions: (AppliedCaseDecision & { readonly body_sha256: string })[] = [];
  const people = new Map<string, Person>();
  const peopleBy = new Map<string, string>();
  const enrolled = (uid: string): boolean => clusters.get(uid)?.unenrolled_by === null;

  const chain: ChainView = {
    get last() {
      return last;
    },
    accepted: (seq: number) => acceptedBySeq.get(seq),
  };
  const binding = (): LicenseBinding => ({
    genesis_hub_account_id: install?.hub_account_id ?? "000000000000",
    sts_account_id: input.sts_account_id,
  });

  // A policy key's effective value at a position: its applied changes replayed over the default (quiet decays).
  const policyAt =
    (lm: number) =>
    (key: string): Json =>
      replayKey(
        key,
        (policyChanges.get(key) ?? []).filter((x) => x.d.status === "applied").map((x) => x.change),
        fromLastModified(lm),
      ).value;

  // The fold rules in force at the position being walked: what the adopted release here declared, never what the
  // running kernel knows. Before genesis (or a genesis that declared none) the set is empty and every record
  // folds as it did before the rules existed.
  const rulesAt = (): readonly string[] => (adopted as AdoptedRelease | null)?.fold_rules ?? NO_FOLD_RULES;
  const declares = (rules: readonly string[] | undefined, name: string): boolean => rules?.includes(name) ?? false;
  // The authority floor a last-credential guard judges at `lm`, only where the rule is declared.
  const guardFloorAt = (rules: readonly string[] | undefined, lm: number): KeyClass | undefined =>
    declares(rules, "last_credential") ? effectiveFloor("authority", policyAt(lm)) : undefined;

  // Every passkey enrols unless the estate signed a stricter `assurance.enrol_min`, read at the record's position.
  // Genesis and a regenesis claim enrol under the compiled-in default. `rules` is the declared set at the record's
  // position (genesis passes its own; an apply passes the decision's stamp).
  const enrolEnv = (lm: number | null = null, rules: readonly string[] = rulesAt()): EnrolEnv => ({
    party: { rp_id: install?.signing_rp_id ?? "", origin: install?.signing_origin ?? "" },
    models: effective.view?.models ?? input.trust.models,
    enrol_min: lm === null ? ("synced" satisfies KeyClass) : enrolMin(policyAt(lm)),
    ...(declares(rules, "cap_unattested") ? { cap_unattested: true } : {}),
  });

  // The effective key floor of a decision at its position (kernel/assurance.ts): restraint is never floored.
  const floorFor = (kind: AuthorityKind, cls: KindClass, lm: number): KeyClass =>
    effectiveFloor(floorRowFor(kind, cls), policyAt(lm));

  const recordFloor = (
    kind: AuthorityKind,
    cls: KindClass,
    lm: number,
    payload: Payload,
    facts: LockFacts,
    keepers: readonly KeeperView[],
  ): KeyClass => recordFloorOf(kind, cls, policyAt(lm), payload, facts, keepers);

  const assuranceFacts = (views: readonly KeeperView[], lm: number): AssuranceFacts =>
    assuranceFactsOf(views, policyAt(lm));

  // The newest Witness checkpoint, verified with the bound key, naming this install. One that verifies but names
  // another generation, genesis or account is a disagreement; one that does not verify is no checkpoint.
  const verified = new Map<string, Checkpoint | null>();
  let disagreed = false;
  const disagree = (): void => {
    if (!disagreed) alarm("WITNESS_DISAGREES");
    disagreed = true;
  };
  const checkpoint = (): Checkpoint | null => {
    if (witness === null || input.checkpoint === null || install === null) return null;
    const bound = witness;
    const cached = verified.get(bound.checkpoint_spki);
    if (cached !== undefined) return cached;
    const r = verifyCheckpoint(input.checkpoint, bound);
    let cp: Checkpoint | null = r.ok ? r.checkpoint : null;
    if (cp !== null && !namesInstall(cp, install, bound)) {
      disagree();
      cp = null;
    }
    verified.set(bound.checkpoint_spki, cp);
    return cp;
  };

  // -------------------------------------------------------------------------------------------------------------
  // Credentials and freezes.

  const findCredential = (credentialId: string): { keeper: string; credential: KeeperCredential } | null => {
    for (const k of roster.keepers) {
      for (const c of k.credentials)
        if (c.credential_id === credentialId) return { keeper: k.keeper_id, credential: c };
    }
    return null;
  };

  const frozenAt = (now: Now): Set<string> => {
    const out = new Set<string>();
    for (const f of freezes) {
      if (freezeInForce({ lm: f.lm, lifted_at: f.lifted_at } satisfies FreezeView, now).in_force) {
        out.add(f.credential_id);
      }
    }
    return out;
  };

  const updateCredential = (credentialId: string, change: (c: KeeperCredential) => KeeperCredential): void => {
    roster = Object.freeze({
      ...roster,
      keepers: Object.freeze(
        roster.keepers.map((k) =>
          k.credentials.some((c) => c.credential_id === credentialId)
            ? Object.freeze({
                ...k,
                credentials: Object.freeze(
                  k.credentials.map((c) => (c.credential_id === credentialId ? Object.freeze(change(c)) : c)),
                ),
              })
            : k,
        ),
      ),
    });
  };

  const pairedEnrolment = (record: AuthorityRecord, header: BodyHeader, facts: GenesisFacts | null) => {
    const policy = facts?.companion;
    const keys = policy && epoch >= policy.from_epoch ? policy.keys : undefined;
    return pairedSignature(keys, header.actor, "enrol", record.body_c14n, {
      ceremonies: record.ceremonies,
      ml_dsa_87_v1: record.enrol_ml_dsa_87_v1,
    });
  };

  // Verifies one assertion over a body. On success returns the update to store when the record is accepted.
  type Verified = { readonly ok: true; readonly signer: Signer; readonly store: () => void } | Fail;
  const verifySig = (sig: KeeperSig, bodyC14n: string, lm: number, actor: string | null, created: string): Verified => {
    const found = findCredential(sig.credential_id);
    if (found === null) return fail("unknown_credential");
    if (actor !== null && found.keeper !== actor) return fail("signer_not_actor");
    const policy = genesisFacts?.companion;
    const keys = policy && epoch >= policy.from_epoch ? policy.keys : undefined;
    if (!pairedSignature(keys, found.keeper, actor === null ? "cosig" : "sig", bodyC14n, sig))
      return fail("bad_signature");
    const c = found.credential;
    const party = enrolEnv().party;
    const rawFloor = input.counter_floors?.get(c.credential_id);
    // Apply a cross-ledger counter floor only to records landing at or after that floor was established so historical
    // records written before the Defend counter existed remain deterministic on replay.
    const floor = rawFloor !== undefined && lm >= rawFloor.last_counter_at ? rawFloor : undefined;
    const r = verifyKeeperAssertion({
      sig,
      body_c14n: bodyC14n,
      last_modified_ms: lm,
      credential: {
        credential_id: c.credential_id,
        alg: c.alg,
        spki: c.spki,
        backup_eligible: c.backup_eligible,
        key_class: c.key_class,
      },
      mark: c.mark,
      party,
      ...(floor === undefined ? {} : { counter_floor: floor }),
    });
    if (!r.ok) {
      if (r.reason === "key_class_changed") alarm("KEEPER_KEY_CLASS_CHANGED", { credential_id: c.credential_id });
      if (r.reason === "key_cloned") {
        // The counter rule runs after cryptographic signature verification (webauthn.ts), so only a genuine signature
        // from the credential's private key can reach here. Once distrusted, further low-counter submissions fail as
        // `credential_distrusted` without raising duplicate clone alarms.
        if (c.state === "distrusted") return fail("credential_distrusted");
        if (c.state === "live") {
          updateCredential(c.credential_id, (cur) => (cur.state === "live" ? { ...cur, state: "distrusted" } : cur));
        }
        alarm("KEEPER_KEY_CLONED", { credential_id: c.credential_id });
      }
      return fail(r.reason);
    }
    const store = (): void => {
      const prior = signedAt.get(c.credential_id);
      if (prior === undefined || (parseUtcSeconds(created) ?? 0) > (parseUtcSeconds(prior) ?? 0)) {
        signedAt.set(c.credential_id, created);
      }
      updateCredential(c.credential_id, (cur) => ({
        ...cur,
        mark: Object.freeze({ ...r.mark }),
        backed_up: r.backed_up,
        backed_up_since: r.backed_up ? (cur.backed_up ? cur.backed_up_since : lm) : null,
        synced_copy_seen: cur.synced_copy_seen || r.counter_outcome === "synced_copy",
        last_used_at: lm,
      }));
    };
    return { ok: true, signer: { keeper_id: found.keeper, credential_id: c.credential_id }, store };
  };

  // -------------------------------------------------------------------------------------------------------------
  // Decisions: quorum, locks, maturity and effects.

  const lifecycle = (d: Pick<Decision, "seq" | "lm" | "body_c14n" | "record">, signer: Signer | null) => {
    const rec: LifecycleRecord = {
      seq: d.seq ?? last?.seq ?? 0,
      lm: fromLastModified(d.lm),
      body_c14n: d.body_c14n,
      ...(d.record.ceremonies === undefined ? {} : { ceremonies: d.record.ceremonies }),
      signer,
    };
    return rec;
  };

  const lockFor = (d: Decision | LockPreview, solo: boolean): number => {
    const row = lockRowFor(d.kind, d.cls as AuthorityClass, d.facts);
    // The meet's floors are never below this kernel's own; until adoption the stricter lock applies. A solo lock is
    // the estate's signed `assurance.solo_locks` entry for the row when it has one (solo.ts).
    const met = effective.view?.floors.locks[row];
    const mine = solo ? soloLockSeconds(row, policyAt(d.lm)("assurance.solo_locks")) : lockSeconds(row, false);
    const base = met === undefined ? mine : Math.max(mine, solo ? met.solo_lock_s : met.lock_s);
    return Math.min(capped(d, firstWeek(d, base, solo), solo), AUTHORITY_LOCK_CAP_S);
  };

  // The first-week baseline (`baselinePass`, wired): a solo `quiet` signed inside the window the run facts prove,
  // quieting only findings of a proven run before it, ceiling equal to its total and nothing at CRITICAL, waits the
  // baseline lock instead of its solo lock. It only ever shortens a lock to the baseline's; an unproven fact (no facts,
  // an unknown basis run) leaves the lock as it was. A longer signed `assurance.solo_locks` in force at the record's
  // position ends the window: the stricter control the keepers opted into is never
  // shortened back to the baseline's.
  const firstWeek = (d: Decision | LockPreview, base: number, solo: boolean): number => {
    if (!solo || d.cls !== "quiet" || runFacts === null || !("payload" in d)) return base;
    if (soloLocksLengthened(policyAt(d.lm)("assurance.solo_locks"))) return base;
    const quiet = quietOfPayload(d.payload);
    if (quiet === null) return base;
    const rule = baselineRule(effective.view?.floors.caps.baseline);
    const basis = runFacts.runs.find((r) => r.run_id === quiet.run_id) ?? null;
    const pass = baselinePass(
      {
        cls: d.cls,
        solo,
        first_complete_run_ms: runFacts.first_complete_ms,
        record_ms: d.lm,
        basis_run_ms: basis?.at_ms ?? null,
        quiets: quiet.quiets.length,
        quiets_total: quiet.quiets_total,
        ceiling: quiet.ceiling,
        critical: basis === null || basis.critical || quietsCritical(d.payload),
      },
      rule,
    );
    return pass ? Math.min(base, baselineLockSeconds(rule)) : base;
  };

  // An unlocked record takes one of its author's slots for the UTC day it became active (caps.ts). Past the cap it
  // waits the past-cap lock instead, as a "not before" (these classes have no veto, so no lock of their own; their
  // author may still withdraw), and a locked record takes no slot. Ledger order is the swap: two records can never
  // both take the last slot.
  const capped = (d: Decision | LockPreview, base: number, solo: boolean): number => {
    if (!("payload" in d)) return base;
    d.counted = undefined;
    const as = countedAs(d.cls, base);
    if (as !== "quiet_narrow" && as !== "authority") return base;
    const at = d.active_ms ?? d.lm;
    const day = capWindow(at);
    let used = 0;
    for (const x of decisions) {
      if (x !== d && x.author === d.author && x.counted?.kind === as && capWindow(x.counted.at_ms) === day) used += 1;
    }
    if (withinCap(used, effectiveCaps(policyAt(d.lm)("assurance.unlocked_caps"))[as])) {
      d.counted = { kind: as, at_ms: at };
      return base;
    }
    const past = pastCap(as, solo);
    if (past.kind === "lock") d.not_before_ms = Math.max(d.not_before_ms ?? 0, at + past.lock_s * S);
    return base;
  };

  // Both solo locks and signed notice holds run from the later of activation and delivery.
  const isSolo = (d: Decision): boolean => d.count.need.available && d.count.need.solo && d.lock_s > 0;
  const noticeAtForHash = (hash: string): number | null =>
    checkpoint()?.notices.find((n) => n.record_hash === hash)?.sent_at ?? null;
  const noticeAt = (d: Decision): number | null => noticeAtForHash(d.hash);
  // Away mode (sologuards.ts): while `assurance.away_until` is set, no solo lock matures before it plus 12 hours. The
  // record that ends it is the one it does not hold.
  type TimingDecision = Pick<
    Decision,
    "kind" | "source" | "cls" | "lock_s" | "lm" | "active_ms" | "vetoes" | "withdrawals" | "not_before_ms" | "hash"
  >;
  const needsNotice = (d: TimingDecision, solo: boolean): boolean =>
    (noticeHold || solo) &&
    witness !== null &&
    d.source === "hub" &&
    (d.cls === "special" || !FLOATING_CLASSES.has(d.cls));
  const timingInput = (d: TimingDecision, now: Now, solo: boolean, endsAway: boolean): LockInput => {
    const required = needsNotice(d, solo);
    const noticed =
      required && d.active_ms !== null ? soloNotBefore(d.active_ms, d.lock_s, noticeAtForHash(d.hash)) : null;
    const away = solo && !endsAway ? awayHoldUntil(policyAt(earlyOf(now))(AWAY_KEY)) : null;
    const bounds = [d.not_before_ms, noticed ?? undefined, away ?? undefined].filter((x) => x !== undefined);
    return {
      kind: d.kind,
      cls: d.cls as KindClass,
      lock_s: d.lock_s,
      created_ms: d.lm,
      active_ms: d.active_ms,
      vetoes: d.vetoes,
      withdrawals: d.withdrawals,
      interference_ms: walk.interference_ms,
      awaiting_notice: required && noticed === null,
      ...(bounds.length === 0 ? {} : { not_before_ms: Math.max(...bounds) }),
      degraded: degraded !== null,
    };
  };
  const lockInput = (d: Decision, now: Now) =>
    timingInput(d, now, isSolo(d), d.payload.kind === "policy" && d.payload.key === AWAY_KEY);

  // Ends one decision: it stops waiting, or its effect drops out. A policy change leaves its key's list.
  // A quiet kind's Witness effect leaves witness_records with it, so an ended except, drill or acknowledgement is
  // not honoured after it ends (principle 6).
  const dropFrom = <T>(list: T[], item: T): void => {
    const i = list.indexOf(item);
    if (i >= 0) list.splice(i, 1);
  };
  const dropEmber = (list: AppliedEmber<EmberDrill | EmberExcept>[], by: string): void => {
    const i = list.findIndex((x) => x.by === by);
    if (i >= 0) list.splice(i, 1);
  };
  const endDecision = (d: Decision): void => {
    const wasApplied = d.status === "applied";
    d.status = "ended";
    if (wasApplied) {
      if (d.payload.kind === "drill") dropEmber(drills, d.body_sha256);
      else if (d.payload.kind === "except") dropEmber(exceptions, d.body_sha256);
      else if (d.payload.kind === "baseline_accept") dropFrom(baselineAccepts, d.payload.accept);
      else if (d.payload.kind === "chain_ack") dropFrom(acknowledged, d.payload.fork);
      else if (d.payload.kind === "case_decision") {
        const i = caseDecisions.findIndex((c) => c.body_sha256 === d.body_sha256);
        if (i >= 0) caseDecisions.splice(i, 1);
      }
    }
    if (d.payload.kind === "policy") {
      const list = policyChanges.get(d.payload.key);
      if (list !== undefined)
        policyChanges.set(
          d.payload.key,
          list.filter((e) => e.d !== d),
        );
    }
  };

  // `keeper.remove reason compromised` ends what the removed keeper signed that quiets the watch or keeps acting on its
  // own: quiet and quiet.narrow decisions it signed, and every standing order it authored (defend.md, the
  // defend.order_end row: "of the author ends the order outright"). An order is ended for good, not stood down, so no countermand brings it back.
  const endQuietingBy = (keeper: string): void => {
    for (const d of decisions) {
      if (d.status === "failed" || d.status === "ended") continue;
      const order = d.cls === "defend" && (d.payload.kind === "defend_order" || d.payload.kind === "proof_order");
      if (d.cls !== "quiet" && d.cls !== "quiet.narrow" && !order) continue;
      // A quieting is ended by any of its signers; an order by its author (a compromised co-signer does not make an
      // honest keeper's order the attacker's).
      if (order ? d.author !== keeper : !d.signers.some((s) => s.keeper_id === keeper)) continue;
      endDecision(d);
    }
  };

  // Whether an applied pass is still in force at `at`: an accept_class or a policy change before its end.
  const passLive = (d: Decision, at: number): boolean => {
    if (d.payload.kind === "accept_class") return d.payload.accept.expires_ms > at;
    if (d.payload.kind === "policy")
      return d.payload.change.expires_ms === undefined || d.payload.change.expires_ms > at;
    return false;
  };

  // A regenesis claim takes effect: a new epoch rooted at the claim, one keeper, floors, nothing waiting.
  const applyRegenesis = (d: Decision): FoldRefusal | null => {
    if (d.payload.kind !== "regenesis" || placement === null) return "bad_claim";
    const r = foundRegenesis(roster, lifecycle(d, null), enrolEnv(null, d.rules ?? NO_FOLD_RULES));
    if (!r.ok) return r.reason;
    roster = r.roster;
    quorums = Object.freeze({ quiet: 1, access: 1, root: 1, defend: 1 });
    epoch += 1;
    placement = { ...placement, epoch, epoch_root: d.hash };
    for (const other of decisions) {
      if (
        other !== d &&
        (other.status === "open" || (other.status === "applied" && other.payload.kind === "defend_order"))
      ) {
        endDecision(other);
      }
    }
    freezes.length = 0;
    signedRecovery = null;
    // Defend stands paused by a recovery until a resume.
    recoveredByRegenesis = true;
    if (d.payload.carry === "none") policyChanges.clear();
    // A recovery starts from one keeper and nobody else: readers are invited again.
    people.clear();
    peopleBy.clear();
    return null;
  };

  const beforeDefend = (): boolean =>
    install?.generation === 1 &&
    genesisFacts !== null &&
    genesisFacts.defend === null &&
    !decisions.some((d) => d.kind === "defend.enable");

  const channelKeepers = (now: Now) =>
    keeperViews(roster, frozenAt(now))
      .filter((k) => k.state === "confirmed")
      .map((k) => k.keeper_id);

  const applyEffect = (d: Decision): FoldRefusal | null => {
    const signer: Signer = { keeper_id: d.author, credential_id: d.author_credential };
    const lifecycleResult = (r: KeeperResult): FoldRefusal | null => {
      if (!r.ok) return r.reason;
      roster = r.roster;
      if (r.compromised === true && r.subject !== null) endQuietingBy(r.subject);
      return null;
    };
    switch (d.kind) {
      case "defend.resume":
        recoveredByRegenesis = false;
        return null;
      case "keeper.invite":
        return lifecycleResult(applyInvite(roster, lifecycle(d, signer)));
      case "keeper.confirm":
        return lifecycleResult(applyConfirm(roster, lifecycle(d, signer)));
      case "keeper.remove":
        return lifecycleResult(applyRemove(roster, lifecycle(d, signer), guardFloorAt(d.rules, d.lm)));
      case "credential.add":
        return lifecycleResult(
          applyCredentialAdd(roster, lifecycle(d, signer), enrolEnv(d.lm, d.rules ?? NO_FOLD_RULES)),
        );
      case "credential.revoke":
        return lifecycleResult(applyCredentialRevoke(roster, lifecycle(d, signer), guardFloorAt(d.rules, d.lm)));
      case "trust.restrict":
        return lifecycleResult(applyTrustRestrict(roster, lifecycle(d, signer), guardFloorAt(d.rules, d.lm)));
      case "quorum.set": {
        if (d.payload.kind !== "quorum") return "bad_body";
        const r = checkQuorumSet(d.payload.quorums, quorums, census(keeperViews(roster)));
        if (!r.ok) return r.reason;
        quorums = d.payload.quorums;
        return null;
      }
      case "witness.bind":
        if (d.payload.kind === "witness") witness = d.payload.binding;
        return null;
      case "people.set":
        if (d.payload.kind !== "people") return "bad_body";
        peopleBy.delete(d.payload.set.email_hmac);
        if (d.payload.set.role === "none") people.delete(d.payload.set.email_hmac);
        else {
          const { email_hmac, display } = d.payload.set;
          people.delete(email_hmac);
          people.set(email_hmac, Object.freeze({ email_hmac, display, role: "viewer" }));
          peopleBy.set(email_hmac, d.body_sha256);
        }
        return null;
      case "release.adopt":
        if (d.payload.kind === "adopt") {
          // Judged again as it takes effect: an adoption that took effect since this one was classified may have
          // turned a rule on that this one would now drop.
          if (droppedFoldRules(rulesAt(), d.payload.release.fold_rules).length > 0) return "rules_dropped";
          adopt(d.payload.release);
          adoptBase = d.payload.base;
          appliedAdoptions.add(d);
          if (d.payload.base.params_sha256 !== null) {
            releaseParams.set(d.payload.base.release_sha256, d.payload.base.params_sha256);
          }
        }
        return null;
      case "install.params": {
        if (d.payload.kind !== "params") return null;
        const p = d.payload;
        // Two waiting records for one parameter: the second to take effect is stale by then.
        const at = d.effective_at ?? d.lm;
        for (const c of p.params.changes) {
          const was = signedParamAt(c.stack, c.name, at, p.params);
          if (was !== null && was !== c.before_sha256) return "param_stale";
        }
        // Two waiting records can move the notice and owner addresses onto one value; the second is refused here.
        if (noticeIsOwner(p.params.changes, (stack, name) => signedParamAt(stack, name, at))) {
          return "param_notice_is_owner";
        }
        const until = paramsUntil(p.params.expires_ms, p.time_boxed, at, FLOORS.install.params_timebox_max_s);
        for (const c of p.params.changes) {
          const was = signedParams.get(paramId(c.stack, c.name));
          const wasShown = was === undefined ? null : signedShownAt(was, at);
          signedParams.set(paramId(c.stack, c.name), {
            stack: c.stack,
            name: c.name,
            value: c.after_sha256,
            before: c.before_sha256,
            by: d.body_sha256,
            until,
            shown: c.shown,
            before_shown: wasShown !== null && textSha256(wasShown) === c.before_sha256 ? wasShown : null,
          });
        }
        return null;
      }
      case "recovery.set":
        if (d.payload.kind === "recovery") {
          recoveryLockDays = d.payload.lock_days;
          if (d.payload.commitment !== undefined) signedRecovery = d.payload.commitment;
        }
        return null;
      case "regenesis":
        return applyRegenesis(d);
      case "license.install":
        if (d.payload.kind === "license") installed.push({ text: d.payload.text, position: d.seq ?? last?.seq ?? 0 });
        return null;
      case "policy.change":
        if (d.payload.kind === "policy") {
          if (
            d.cls === "quiet" &&
            (d.payload.key === "scope.accounts" || d.payload.key === "scope.clusters") &&
            !beforeDefend()
          )
            return "scope_holds_live";
          const list = policyChanges.get(d.payload.key) ?? [];
          if (d.payload.key === "agents.model_target") {
            const change = d.payload.change;
            if (
              install === null ||
              !isModelTarget(change.change.value) ||
              !modelAuthorityMatches(change.change.value.ref, modelAuthorityOf(install))
            )
              return "bad_model_target";
            const before = replayKey(
              d.payload.key,
              list.map((x) => x.change),
              fromLastModified(d.effective_at ?? d.lm),
            );
            if (change.before_sha256 !== valueSha256(before.value)) return "stale_model_target";
          }
          // The position travels with the change, so a quiet decision is named by its record (`held_by: <seq>`).
          list.push({ d, change: d.seq === null ? d.payload.change : { ...d.payload.change, seq: d.seq } });
          policyChanges.set(d.payload.key, list);
        }
        return null;
      case "witness.change":
        if (d.payload.kind === "witness_change") witnessChange = d.payload.change;
        return null;
      case "revoke":
        if (d.payload.kind === "revoke") {
          const t = decisionByBody.get(d.payload.target);
          if (t !== undefined && (t.status === "open" || t.status === "applied")) endDecision(t);
        }
        return null;
      case "witness.channels":
        if (d.payload.kind === "channels") {
          // Another route may have taken effect during approval or the lock. Never erase that
          // coverage with an earlier partial set or let a loud addition become a replacement.
          const j = judgeChannels(
            channels ?? [],
            d.payload.channels,
            channelKeepers(nowAt(d.effective_at ?? d.lm, cap)),
          );
          if (!j.ok) return j.reason;
          if (d.cls === "loud" && j.cls !== "loud") return "bad_body";
          channels = d.payload.channels;
        }
        return null;
      case "secret.stage":
        if (d.payload.kind === "stage") stages.push(Object.freeze({ ...d.payload.stage, by: d.body_sha256 }));
        return null;
      case "ember.drill":
        if (d.payload.kind === "drill" && d.effective_at !== undefined)
          drills.push(Object.freeze({ ...d.payload.drill, by: d.body_sha256, effective_at: d.effective_at }));
        return null;
      case "ember.except":
        if (d.payload.kind === "except" && d.effective_at !== undefined)
          exceptions.push(Object.freeze({ ...d.payload.except, by: d.body_sha256, effective_at: d.effective_at }));
        return null;
      case "baseline.accept":
        if (d.payload.kind === "baseline_accept") baselineAccepts.push(d.payload.accept);
        return null;
      case "chain.acknowledge":
        if (d.payload.kind === "chain_ack") acknowledged.push(d.payload.fork);
        return null;
      // A run's seal and publication need what they name still applied when they take effect; ending a run or
      // withdrawing a Proof that is still waiting stops it from ever taking effect.
      case "proof.seal":
      case "proof.publish": {
        const named =
          d.payload.kind === "proof_seal"
            ? d.payload.order
            : d.payload.kind === "proof_publish"
              ? d.payload.seal
              : null;
        return named !== null && decisionByBody.get(named)?.status === "applied" ? null : "unknown_target";
      }
      case "proof.end":
      case "proof.withdraw": {
        const named =
          d.payload.kind === "proof_end"
            ? d.payload.order
            : d.payload.kind === "proof_withdraw"
              ? d.payload.publish
              : null;
        const t = named === null ? undefined : decisionByBody.get(named);
        if (t !== undefined && t.status === "open") endDecision(t);
        return null;
      }
      case "case.close":
      case "case.downgrade":
        if (d.payload.kind === "case_decision") {
          caseDecisions.push(
            Object.freeze({
              ...d.payload.decision,
              effective_at_ms: d.effective_at ?? 0,
              seq: d.seq,
              body_sha256: d.body_sha256,
            }),
          );
        }
        return null;
      case "cluster.enrol":
        if (d.payload.kind !== "cluster_enrol") return "bad_body";
        // Two enrolments of one cluster can wait at once; the second to mature finds it enrolled.
        if (enrolled(d.payload.enrolment.uid)) return "cluster_enrolled";
        clusters.delete(d.payload.enrolment.uid);
        clusters.set(d.payload.enrolment.uid, { enrolment: d.payload.enrolment, unenrolled_by: null });
        return null;
      case "cluster.rekey": {
        if (d.payload.kind !== "cluster_rekey") return "bad_body";
        const c = clusters.get(d.payload.uid);
        if (c === undefined || c.unenrolled_by !== null) return "cluster_unknown";
        c.enrolment = Object.freeze({ ...c.enrolment, sign_key_arn: d.payload.sign_key_arn, spki: d.payload.spki });
        return null;
      }
      case "cluster.unenrol":
        if (d.payload.kind === "cluster_unenrol") {
          for (const uid of d.payload.uids) {
            const c = clusters.get(uid);
            if (c !== undefined && c.unenrolled_by === null) c.unenrolled_by = d.body_sha256;
          }
        }
        return null;
      case "credential.freeze":
        if (d.payload.kind === "freeze") {
          const f: FreezeRec = {
            credential_id: d.payload.credential_id,
            owner: d.payload.owner,
            by: d.author,
            lm: d.lm,
            lifted_at: null,
          };
          freezes.push(f);
          const sd = standdownByBody.get(d.body_sha256);
          if (sd !== undefined) sd.freeze_of = f;
        }
        return null;
      default:
        return null;
    }
  };

  // W-A3: with `signing.notice_hold`, a record that does not float matures only once a Witness checkpoint names it
  // as noticed at or before the instant of maturity. Before any Witness is bound nothing can notice a record, so the
  // hold has nothing to wait for (and `witness.bind` itself could never mature); it starts with the binding.
  // A solo record is held for its notice whatever the signed hold says: `signing.notice_hold` is fixed while K = 1.
  const noticeHeld = (d: TimingDecision, now: Now, solo: boolean): boolean =>
    needsNotice(d, solo) && !noticedBy(checkpoint(), d.hash, fromLastModified(now.early));
  const heldByNotice = (d: Decision, now: Now): boolean => noticeHeld(d, now, isSolo(d));

  // Projection and maturation resolve the same timing input, interference and notice gate.
  const removalTiming = (d: TimingDecision, now: Now, solo: boolean, hold: boolean = false) => {
    const input = timingInput(d, now, solo, false);
    const state = lockState(hold ? { ...input, degraded: true } : input, now);
    return {
      state,
      get noticeHeld() {
        return noticeHeld(d, now, solo);
      },
    };
  };

  // A recovery gate can delay application, but only a missing notice leaves the cancellation deadline open.
  // Compare the cancel's exact LastModified even during settlement or a clock-capped replay.
  const waiting = (d: Decision, now: Now, lm = now.early): boolean => {
    if (d.status !== "open") return false;
    const input = lockInput(d, now);
    const s = lockState(input, now);
    if (s.state === "pending") return true;
    if (s.state !== "locked" && s.state !== "applied") return false;
    if (d.kind === "regenesis") return input.awaiting_notice === true || lm < s.effective_at;
    return s.state === "locked" || heldByNotice(d, now);
  };

  // Applies every open decision whose lock has matured at `at`, in order of effective time then acceptance. A change
  // to away mode that applies releases the solo records it held, so they are judged again in a second pass.
  const mature = (now: Now): Done => {
    if (matureOnce(now)) matureOnce(now);
    return DONE;
  };
  const matureOnce = (now: Now): boolean => {
    let awayChanged = false;
    const ready: { d: Decision; effective_at: number }[] = [];
    for (const d of decisions) {
      if (d.status !== "open" || d.active_ms === null || d.gate !== undefined) continue;
      const removal = d.kind === "install.decommission" ? removalTiming(d, now, isSolo(d)) : null;
      const s = removal?.state ?? lockState(lockInput(d, now), now);
      if (s.state !== "applied" || (removal?.noticeHeld ?? heldByNotice(d, now))) continue;
      ready.push({ d, effective_at: s.effective_at });
    }
    ready.sort((a, b) => a.effective_at - b.effective_at || a.d.idx - b.d.idx);
    for (const { d, effective_at } of ready) {
      // An earlier effect in this batch may already have ended the decision.
      if (d.status !== "open") continue;
      d.effective_at = effective_at;
      const why = applyEffect(d);
      if (why === null) {
        d.status = "applied";
        if (d.facts.census_drop === true) censusDrops.push(effective_at);
        if (d.payload.kind === "policy" && d.payload.key === AWAY_KEY) awayChanged = true;
      } else {
        d.status = "failed";
        d.failed = why;
      }
    }
    return awayChanged;
  };

  // -------------------------------------------------------------------------------------------------------------
  // One record.

  interface Entry {
    readonly c: Candidate;
    readonly body_sha256: string;
    readonly hash: string;
  }

  const refuse = (e: Entry, kind: AuthorityKind | null, reason: FoldRefusal): Done => {
    refusedBodies.add(e.body_sha256);
    refused.push(
      Object.freeze({ source: e.c.source, seq: e.c.seq, lm: e.c.lm, body_sha256: e.body_sha256, kind, reason }),
    );
    return DONE;
  };

  const join = (e: Entry, cls?: KindClass): Done => {
    hooks?.accepted?.(e.c);
    acceptedBodies.set(e.body_sha256, e.c.source);
    if (cls !== undefined) {
      const r = e.c.record;
      acceptedMeta.set(e.body_sha256, {
        cls,
        ...(r.sig === undefined ? {} : { sig: r.sig }),
        ...(r.cosig === undefined ? {} : { cosig: r.cosig }),
      });
    }
    if (e.c.source === "hub" && e.c.seq !== null) {
      last = { seq: e.c.seq, hash: e.hash };
      acceptedBySeq.set(e.c.seq, e.hash);
    }
    return DONE;
  };

  // The class a record takes, and what the fold learned deriving it. Kind rules that decide the class run here.
  type Classified =
    | {
        readonly ok: true;
        readonly cls: AuthorityClass;
        readonly subject: string | null;
        readonly facts: LockFacts;
        readonly revokes: readonly string[];
        readonly payload: Payload;
        readonly target: Decision | Standdown | null;
      }
    | Fail;

  const classify = (e: Entry, header: BodyHeader, body: JsonObject, claimed: Signer | null): Classified => {
    const lm = e.c.lm;
    const atPos = nowAt(lm, cap);
    const ok = (
      cls: AuthorityClass,
      extra: Partial<Omit<Extract<Classified, { ok: true }>, "ok" | "cls">> = {},
    ): Classified => ({
      ok: true,
      cls,
      subject: extra.subject ?? null,
      facts: extra.facts ?? {},
      revokes: extra.revokes ?? [],
      payload: extra.payload ?? { kind: "none" },
      target: extra.target ?? null,
    });
    const dry = (r: KeeperResult): KeeperResult => r;
    const rec = lifecycle({ seq: e.c.seq, lm, body_c14n: e.c.record.body_c14n, record: e.c.record }, claimed);
    switch (header.kind) {
      case "keeper.invite": {
        const r = dry(applyInvite(roster, rec));
        return r.ok ? ok("root") : fail(r.reason);
      }
      case "keeper.confirm": {
        const r = dry(applyConfirm(roster, rec));
        if (!r.ok) return fail(r.reason);
        // A co-founder genesis invited joins without the one-to-two lock: genesis already chose them. Their invite is
        // the one at position 0.
        const facts = censusFacts(roster, r.roster, floorFor(header.kind, "root", lm));
        const fromGenesis = roster.invites.some((i) => i.seq === 0 && i.keeper_id === r.subject);
        return ok("root", {
          subject: r.subject,
          facts: fromGenesis ? { ...facts, census_raise: false } : facts,
        });
      }
      case "keeper.remove": {
        const r = dry(applyRemove(roster, rec, guardFloorAt(rulesAt(), lm)));
        if (!r.ok) return fail(r.reason);
        const subject = r.subject;
        const held = roster.keepers.find((k) => k.keeper_id === subject)?.credentials.map((c) => c.credential_id);
        return ok("root", {
          subject,
          facts: censusFacts(roster, r.roster, floorFor(header.kind, "root", lm)),
          revokes: held ?? [],
        });
      }
      case "credential.add": {
        const r = dry(applyCredentialAdd(roster, rec, enrolEnv(lm)));
        return r.ok ? ok("root") : fail(r.reason);
      }
      case "credential.revoke": {
        if (claimed === null) return fail("unknown_credential");
        const r = dry(applyCredentialRevoke(roster, rec, guardFloorAt(rulesAt(), lm)));
        if (!r.ok) return fail(r.reason);
        const cls = r.cls ?? "root";
        const facts = cls === "root" ? censusFacts(roster, r.roster, floorFor(header.kind, "root", lm)) : {};
        const id = body.credential_id as string;
        return ok(cls, { subject: r.subject, facts, revokes: [id] });
      }
      case "trust.restrict": {
        const r = dry(applyTrustRestrict(roster, rec, guardFloorAt(rulesAt(), lm)));
        return r.ok ? ok("root") : fail(r.reason);
      }
      case "credential.freeze": {
        if (claimed === null) return fail("unknown_credential");
        if (!ownFields(body, ["credential_id", "reason"])) return fail("bad_body");
        const { credential_id, reason } = body;
        if (!isBase64Url(credential_id) || typeof reason !== "string" || !FREEZE_REASONS.has(reason)) {
          return fail("bad_body");
        }
        const found = findCredential(credential_id);
        if (found === null) return fail("unknown_credential");
        if (found.credential.state === "revoked") return fail("credential_revoked");
        if (found.credential.state === "distrusted") return fail("credential_distrusted");
        const prior = freezes.map((f) => ({ signer_keeper: f.by, credential_id: f.credential_id, lm: f.lm }));
        const repeat = checkFreezeRepeat(prior, { signer_keeper: claimed.keeper_id, credential_id, lm });
        if (!repeat.ok) return fail("freeze_repeat");
        const cls = freezeClass({ signer_keeper: claimed.keeper_id, owner_keeper: found.keeper });
        return ok(cls, { subject: found.keeper, payload: { kind: "freeze", credential_id, owner: found.keeper } });
      }
      case "quorum.set": {
        if (!ownFields(body, ["quorum"])) return fail("bad_body");
        const q = readQuorums(body.quorum);
        if (q === null) return fail("bad_quorum");
        const r = checkQuorumSet(q, quorums, census(keeperViews(roster, frozenAt(atPos))));
        if (!r.ok) return fail(r.reason);
        return ok("root", { facts: { long: r.lowers }, payload: { kind: "quorum", quorums: q } });
      }
      case "defend.pause": {
        if (!ownFields(body, ["reason"]) || !isText(body.reason, MAX_REASON_CHARS)) return fail("bad_body");
        return ok("standdown");
      }
      // The body genesis carries as `defend` (5), read by the same reader; class defend, its `defend.enable` floor row.
      case "defend.enable": {
        if (
          !ownFields(body, DEFEND_ENABLE_FIELDS, ["member_deployment", "defend_deployment"]) ||
          !validMemberDeploymentField(header.kind, body)
        )
          return fail("bad_body");
        const deployment = readDefendDeployment(body.defend_deployment);
        if (body.defend_deployment !== undefined && deployment === null) return fail("bad_body");
        if (
          deployment === null &&
          decisions.some((d) => d.payload.kind === "defend_prepare" && (d.status === "applied" || waiting(d, atPos))) &&
          !decisions.some(
            (d) => d.payload.kind === "defend_enable" && d.payload.staged === true && d.status === "applied",
          )
        )
          return fail("bad_body");
        if (
          deployment !== null &&
          (deployment.expires_ms <= lm ||
            deployment.expires_ms > lm + DEFEND_DEPLOYMENT_WINDOW_MS ||
            (deployment.stage === "prepare" && body.member_deployment !== undefined))
        )
          return fail("bad_body");
        const own: Record<string, Json> = {};
        for (const f of DEFEND_ENABLE_FIELDS) own[f] = body[f] as Json;
        const defend = readDefendChoice(own);
        if (defend === null) return fail("bad_body");
        // Turning Defend on needs a Defend licence at the record's LastModified, as a licensed policy change does.
        const status = licenseStatusAtRecord(installed, keysNow(), binding(), fromLastModified(lm));
        if (!licenseAdmits("defend", status).ok) return fail("unlicensed");
        // Preparation does not turn on Defend, even after its quorum and hold are met.
        return deployment?.stage === "prepare"
          ? ok("defend", { payload: { kind: "defend_prepare", expires_ms: deployment.expires_ms } })
          : ok("defend", {
              payload: {
                kind: "defend_enable",
                defend,
                ...(deployment ? { staged: true as const, activation_expires_ms: deployment.expires_ms } : {}),
              },
            });
      }
      case "defend.disable":
        return ownFields(body, [], ["member_deployment", "local_deployment"]) &&
          validMemberDeploymentField(header.kind, body) &&
          validDefendStandDown(body.local_deployment)
          ? ok("defend")
          : fail("bad_body");
      // Class defend; after a regenesis left Defend paused, the after-recovery lock row applies. Its body names
      // nothing: it ends every pause before it. A verifier's own pause lives in the verifier's head, which no fold
      // reads, so its longer row is the verifier's to hold.
      case "defend.resume":
        if (!ownFields(body, [])) return fail("bad_body");
        return ok("defend", {
          facts: resumeAfterRecovery({ defend_paused_by_recovery: recoveredByRegenesis })
            ? { after_recovery: true }
            : {},
        });
      // Every change is class defend, whatever its direction.
      case "defend.settings": {
        const own: Record<string, Json> = {};
        for (const k of Object.keys(body)) if (!HEADER.has(k)) own[k] = body[k] as Json;
        const change = readDefendSettingsChange(own);
        return change === null ? fail("bad_body") : ok("defend", { payload: { kind: "defend_settings", change } });
      }
      // Class defend, its lock row `defend.order` (one keeper: 1 hour, at once with two, with notices), for either
      // subtype: a managed order keeps every lock of a first enrolment. A managed order starts no earlier than it was drafted.
      case "defend.order": {
        if (orderSubtype(body) === null) return fail("kind_not_in_kernel");
        const order = readOrder(body, parseUtcSeconds(header.created) ?? Number.MAX_SAFE_INTEGER);
        return order === null ? fail("bad_body") : ok("defend", { payload: { kind: "defend_order", order } });
      }
      // A stand-down (standdown.ts): at once, lapsing after its hour unless cosigned, countermandable. It names a
      // `defend.order` this fold holds, by position and hash.
      case "defend.order_end": {
        const ref = readOrderEnd(body);
        if (ref === null) return fail("bad_body");
        const t = decisionByBody.get(ref.body_sha256);
        if (t === undefined || t.kind !== "defend.order" || t.seq !== ref.seq) return fail("unknown_target");
        return ok("standdown", { payload: { kind: "order_end", order: t.body_sha256 } });
      }
      // Class loud, at once. It names an applied standing order this fold holds, by position and hash.
      case "defend.order_review": {
        const review = readOrderReview(body);
        if (review === null) return fail("bad_body");
        const t = decisionByBody.get(review.body_sha256);
        if (t === undefined || t.kind !== "defend.order" || t.seq !== review.seq || t.status !== "applied") {
          return fail("unknown_target");
        }
        return ok("loud", { payload: { kind: "order_review", order: t.body_sha256, review } });
      }
      case "secret.stage": {
        const r = readSecretStage(body);
        return r.ok ? ok("access", { payload: { kind: "stage", stage: r.stage } }) : fail("bad_body");
      }
      case "people.set": {
        // Letting someone read is access; taking it away is restraint and never waits.
        const set = readPeopleSet(body);
        if (set === null) return fail("bad_body");
        return ok(set.role === "viewer" ? "access" : "restraint", { payload: { kind: "people", set } });
      }
      case "license.install": {
        if (!ownFields(body, ["license"]) || typeof body.license !== "string") return fail("bad_body");
        if (install === null) return fail("license_refused");
        const v = licenseStatusAtRecord(
          [{ text: body.license, position: 0 }],
          keysNow(),
          binding(),
          fromLastModified(lm),
        );
        if (v.state !== "valid" && v.state !== "expiring") return fail("license_refused");
        return ok("restraint", { payload: { kind: "license", text: body.license } });
      }
      case "policy.change":
        return classifyPolicy(e, header, body);
      case "suppress":
      case "accept_class":
        return classifyException(header, body);
      case "pass.extend":
        return classifyPassExtend(e, body);
      case "revoke":
        return classifyRevoke(body);
      case "witness.bind": {
        const bound = readWitnessBind(body);
        return bound === null ? fail("bad_body") : ok("root", { payload: { kind: "witness", binding: bound } });
      }
      case "release.adopt": {
        const r = readAdoptBody(body);
        if (r === null) return fail("bad_body");
        // Declared fold rules: a name this kernel does not know is refused here, never priced, because a rule
        // decides every later record's verdict; a set that drops a rule already on is refused the same way.
        if (!foldRulesKnown(r.fold_rules)) return fail("rules_unknown");
        if (droppedFoldRules(rulesAt(), r.fold_rules).length > 0) return fail("rules_dropped");
        const next = resolveTrust(r.trust, own);
        if (next === null) return fail("trust_unknown");
        // The kernel computes the delta from the files themselves; anything it cannot compare widens.
        const current = adopted as AdoptedRelease | null;
        const from = current?.trust === null || current === null ? null : resolveTrust(current.trust, own);
        const delta =
          from === null || current === null
            ? null
            : trustDelta(from, next, {
                adopted: current.kernel_sha256,
                next: r.kernel_sha256,
                guards: { adopted: current.guards, next: r.guards },
              });
        const release: AdoptedRelease = {
          version: r.version,
          release_sha256: r.release_sha256,
          kernel_sha256: r.kernel_sha256,
          trust: r.trust,
          guards: r.guards,
          fold_rules: r.fold_rules,
        };
        if (r.form === "authority") {
          const base: AdoptBaseFacts = {
            version: r.version,
            release_sha256: r.release_sha256,
            seq: null,
            trust_paths: null,
            derived_sha256: null,
            params_sha256: null,
          };
          // An adoption of the release already adopted, naming the same version, kernel, guards and trust, no
          // deployment, adding only rules the kernel's table declares restraining (trust.ts), and dropping none
          // (a drop was refused above): its only change is which rules judge later records. What the authority form
          // cannot compare is a different release's manifests; here the comparison is against itself, so nothing
          // is uncompared. It only restricts, so it takes the restraint class, whose lock row is none
          // (kinds/index.ts classLockRow), as a restraining policy change does. An added rule the table does not
          // declare restraining falls through to the ordinary authority-form adoption below, with its widening floor row (`root.long`).
          const guardsSame =
            current !== null &&
            (r.guards === null || current.guards === null
              ? r.guards === current.guards
              : r.guards.verifier === current.guards.verifier &&
                r.guards.fence_writer === current.guards.fence_writer &&
                r.guards.enclave === current.guards.enclave);
          const added = r.fold_rules.filter((x) => !rulesAt().includes(x));
          if (
            current !== null &&
            body.deployment_intents_sha256 === undefined &&
            r.version === current.version &&
            r.release_sha256 === current.release_sha256 &&
            r.kernel_sha256 === current.kernel_sha256 &&
            guardsSame &&
            current.trust !== null &&
            TRUST_FILES.every((f) => r.trust[f] === current.trust?.[f]) &&
            added.length > 0 &&
            added.every(
              (x) => (FOLD_RULE_TABLE as Readonly<Record<string, { readonly restraining: boolean }>>)[x]?.restraining,
            )
          ) {
            // The base a later adoption is judged from is left as the upgrade left it: this record adopts no new
            // release, so it must not replace the adopted release's base facts (its seq, trust paths and derived
            // manifest) with the nulls the authority form carries, which would unname the rollback check's seq.
            const was = adoptBase as AdoptBaseFacts | null;
            return ok("restraint", {
              payload: {
                kind: "adopt",
                release,
                base: was?.release_sha256 === r.release_sha256 ? was : base,
                widens: [],
                rollback: false,
                below_floor: false,
              },
            });
          }
          // The authority form carries no capability, detection or trust-path manifests, so the kernel cannot rule out
          // what distribution's form would wait its widening floor row (`root.long`) for: it always waits that row. What the trust delta and the
          // guarded code say is named beside it.
          const named = new Set<AdoptWidening>([...trustWidenings(delta), "not_comparable"]);
          const widens: readonly AdoptWidening[] = ADOPT_WIDENINGS.filter((w) => named.has(w));
          return ok("root", {
            facts: { long: true },
            payload: { kind: "adopt", release, base, widens, rollback: false, below_floor: false },
          });
        }
        // Distribution's form: the deltas recomputed from the derived manifests the folder supplied by hash.
        const was = adoptBase as AdoptBaseFacts | null;
        const derivedOf = (sha: string | null): ReturnType<typeof readDerived> =>
          readDerived(manifestBytes(input.trust.manifests, sha));
        const base: AdoptBase | null =
          was === null
            ? null
            : {
                version: was.version,
                release_sha256: was.release_sha256,
                seq: was.seq,
                trust_paths: was.trust_paths,
                derived: derivedOf(was.derived_sha256),
              };
        const j = judgeAdopt(r, base, derivedOf(r.derived_sha256), delta);
        if (!j.ok) return fail(j.reason);
        return ok("root", {
          facts: { long: j.long, below_floor: r.below_floor },
          payload: {
            kind: "adopt",
            release,
            widens: j.widens,
            rollback: r.rollback,
            below_floor: r.below_floor,
            base: {
              version: r.version,
              release_sha256: r.release_sha256,
              seq: r.seq,
              trust_paths: r.trust_paths,
              derived_sha256: r.derived_sha256,
              params_sha256: r.params_sha256,
            },
          },
        });
      }
      case "install.params": {
        const p = readInstallParams(body);
        const in_force = (adopted as AdoptedRelease | null)?.release_sha256 ?? null;
        settings.push({ e, named: p?.release_sha256 ?? null, in_force });
        const created = parseUtcSeconds(header.created);
        if (p === null || created === null) return fail("bad_body");
        if (!adoptedReleases.has(p.release_sha256)) return fail("release_not_adopted");
        // The named release's params.json: signed by its adoption, or the running release's own as its launcher
        // verified it, or as the named release's own release.txt states it.
        const running = input.trust.release;
        const manifestOf = (release: string) => {
          const local = running?.release_sha256 === release ? running.params_sha256 : undefined;
          const digest = releaseParams.get(release) ?? local ?? input.trust.release_params?.get(release);
          return readParamsManifest(manifestJson(manifestBytes(input.trust.manifests, digest)));
        };
        const named = manifestOf(p.release_sha256);
        if (named === null) return fail("params_unknown");
        // A body naming an older adopted release is judged by the stronger of its params.json and the adopted
        // release's, so it cannot take an older, weaker class.
        const current = in_force ?? p.release_sha256;
        let manifest: ParamsManifest = named;
        if (current !== p.release_sha256) {
          const adoptedManifest = manifestOf(current);
          if (adoptedManifest === null) return fail("params_unknown");
          manifest = strongerManifest(named, adoptedManifest);
        }
        const j = judgeInstallParams(p, manifest, (stack, name) => signedParamAt(stack, name, created, p), created);
        if (!j.ok) return fail(j.reason);
        return ok(j.cls, {
          facts: { long: j.long },
          payload: { kind: "params", params: p, time_boxed: j.time_boxed },
        });
      }
      case "install.decommission": {
        const d = readInstallDecommission(body);
        if (d === null) return fail("bad_body");
        if (!adoptedReleases.has(d.release_sha256)) return fail("release_not_adopted");
        return ok("root", { payload: { kind: "decommission", decommission: d } });
      }
      case "recovery.set": {
        const days = body.lock_days;
        if (
          !ownFields(body, ["lock_days"], ["commitment"]) ||
          typeof days !== "number" ||
          !Number.isSafeInteger(days)
        ) {
          return fail("bad_body");
        }
        if (days < RECOVERY_LOCK_DAYS.min || days > RECOVERY_LOCK_DAYS.max) return fail("bad_body");
        if (!Object.hasOwn(body, "commitment")) return ok("root", { payload: { kind: "recovery", lock_days: days } });
        const commitment = body.commitment;
        if (commitment !== null && (typeof commitment !== "string" || !SHA256_HEX.test(commitment))) {
          return fail("bad_body");
        }
        return ok("root", { payload: { kind: "recovery", lock_days: days, commitment } });
      }
      case "approve":
      case "withdraw":
      case "veto":
      case "countermand": {
        // Cancel all waiting (sologuards.ts): a withdraw naming no record, only `all_waiting: true`.
        if (header.kind === "withdraw" && Object.hasOwn(body, "all_waiting")) {
          return ownFields(body, ["all_waiting"]) && body.all_waiting === true ? ok("restraint") : fail("bad_body");
        }
        const fields = header.kind === "veto" ? ["ref", "ref_body_c14n", "reason"] : ["ref", "ref_body_c14n"];
        if (!ownFields(body, fields)) return fail("bad_body");
        if (header.kind === "veto" && !isText(body.reason, MAX_REASON_CHARS)) return fail("bad_body");
        const ref = readRef(body);
        if (ref === null) return fail("bad_body");
        if (header.kind === "countermand") {
          const sd = standdownByBody.get(ref.body_sha256);
          if (sd === undefined) return fail("unknown_target");
          return ok("countermand", { target: sd });
        }
        const d = decisionByBody.get(ref.body_sha256);
        if (d === undefined || (d.seq !== null && d.seq !== ref.seq)) return fail("unknown_target");
        if (header.kind === "withdraw") return ok("restraint", { target: d });
        // A veto of a regenesis claim is restraint and never countermandable; any other veto is a stand-down.
        if (header.kind === "veto") return ok(d.kind === "regenesis" ? "restraint" : "standdown", { target: d });
        // A regenesis claim has no quorum to approve.
        if (d.cls === "special") return fail("unknown_target");
        return ok(d.cls, { target: d });
      }
      default:
        return classifyResilience(header, body, lm, atPos);
    }
  };

  // The resilience kinds (kinds/*.ts). Each reader refuses a malformed body as `bad_body`; the rules that depend on the
  // state before the record are judged here.
  const classifyResilience = (header: BodyHeader, body: JsonObject, lm: number, now: Now): Classified => {
    const created = parseUtcSeconds(header.created) ?? lm;
    const done = (cls: AuthorityClass, payload: Payload, facts: LockFacts = {}): Classified => ({
      ok: true,
      cls,
      subject: null,
      facts,
      revokes: [],
      payload,
      target: null,
    });
    switch (header.kind) {
      case "witness.change": {
        const change = readWitnessChange(body);
        if (change === null) return fail("bad_body");
        if (!adoptedReleases.has(change.release_sha256)) return fail("release_not_adopted");
        if (decisions.some((d) => d.kind === "witness.change" && waiting(d, now))) {
          return fail("witness_change_pending");
        }
        return done("root", { kind: "witness_change", change }, { long: true });
      }
      case "witness.channels": {
        const next = readWitnessChannels(body);
        if (next === null) return fail("bad_body");
        const j = judgeChannels(channels ?? [], next, channelKeepers(now));
        if (!j.ok) return fail(j.reason);
        // Only stages already applied at this record's position can authorize a new webhook address.
        const staged = new Set(stages.filter((s) => s.secret === "notify_address").map((s) => s.fingerprint));
        const kept = (c: Channel) =>
          channels?.some((old) => old.kind === c.kind && old.channel_id === c.channel_id && old.fp === c.fp);
        if (next.some((c) => c.kind === "webhook" && !kept(c) && !staged.has(c.fp))) return fail("bad_body");
        const payload: Payload = { kind: "channels", channels: next };
        return j.cls === "loud" ? done("loud", payload) : done("root", payload, { long: true });
      }
      case "witness.test": {
        const route = readWitnessTest(body);
        return route === null ? fail("bad_body") : done("loud", { kind: "alert_test", route });
      }
      case "witness.ack":
        return readWitnessAck(body) === null ? fail("bad_body") : done("loud", { kind: "none" });
      case "ember.drill": {
        const drill = readEmberDrill(body, created);
        if (drill === null) return fail("bad_body");
        const standing = decisions
          .filter((d) => d.payload.kind === "drill" && (d.status === "applied" || waiting(d, now)))
          .map((d) => (d.payload as Extract<Payload, { kind: "drill" }>).drill);
        if (!drillRateOk(standing, drill)) return fail("drill_rate");
        return done("quiet", { kind: "drill", drill });
      }
      case "ember.except": {
        const except = readEmberExcept(body, created);
        return except === null ? fail("bad_body") : done("quiet", { kind: "except", except });
      }
      case "baseline.accept": {
        const accept = readBaselineAccept(body, created);
        return accept === null ? fail("bad_body") : done("quiet", { kind: "baseline_accept", accept });
      }
      case "chain.acknowledge": {
        const ack = readChainAcknowledge(body);
        return ack === null ? fail("bad_body") : done("quiet", { kind: "chain_ack", fork: ack.fork });
      }
      // Proof (kinds/proof.ts). An order needs a licence that verifies at its LastModified (a private run, the free
      // Watch licence included); a seal and a publication need `proof`, which a Defend licence carries.
      case "proof.order": {
        const order = readProofOrder(body, created);
        if (order === null) return fail("bad_body");
        if (!licenseAdmits("license", licenseStatusAtRecord(installed, keysNow(), binding(), fromLastModified(lm))).ok)
          return fail("unlicensed");
        const repeat = decisions.some(
          (d) => d.status !== "failed" && d.payload.kind === "proof_order" && d.payload.order.run_id === order.run_id,
        );
        return repeat ? fail("proof_run_repeat") : done("defend", { kind: "proof_order", order });
      }
      case "proof.seal": {
        const seal = readProofSeal(body);
        if (seal === null) return fail("bad_body");
        if (!licenseAdmits("proof", licenseStatusAtRecord(installed, keysNow(), binding(), fromLastModified(lm))).ok)
          return fail("unlicensed");
        const t = decisionByBody.get(seal.ref.body_sha256);
        if (t === undefined || t.kind !== "proof.order" || t.seq !== seal.ref.seq || t.status !== "applied") {
          return fail("unknown_target");
        }
        const sealed = decisions.some(
          (d) =>
            d.payload.kind === "proof_seal" &&
            d.payload.order === t.body_sha256 &&
            (d.status === "applied" || waiting(d, now)),
        );
        if (sealed) return fail("proof_sealed");
        return done("loud", { kind: "proof_seal", order: t.body_sha256, statement_sha256: seal.statement_sha256 });
      }
      case "proof.publish": {
        const pub = readProofPublish(body);
        if (pub === null) return fail("bad_body");
        if (!licenseAdmits("proof", licenseStatusAtRecord(installed, keysNow(), binding(), fromLastModified(lm))).ok)
          return fail("unlicensed");
        const t = decisionByBody.get(pub.ref.body_sha256);
        if (t === undefined || t.kind !== "proof.seal" || t.seq !== pub.ref.seq) return fail("unknown_target");
        if (t.status !== "applied" || t.payload.kind !== "proof_seal") return fail("proof_not_sealed");
        if (t.payload.statement_sha256 !== pub.statement_sha256) return fail("proof_not_sealed");
        return done("access", {
          kind: "proof_publish",
          seal: t.body_sha256,
          order: t.payload.order,
          statement_sha256: pub.statement_sha256,
          level: pub.level,
        });
      }
      case "proof.end": {
        const ref = readProofEnd(body);
        if (ref === null) return fail("bad_body");
        const t = decisionByBody.get(ref.body_sha256);
        if (t === undefined || t.kind !== "proof.order" || t.seq !== ref.seq) return fail("unknown_target");
        if (t.status !== "applied" && !waiting(t, now)) return fail("unknown_target");
        return done("restraint", { kind: "proof_end", order: t.body_sha256 });
      }
      case "proof.withdraw": {
        const w = readProofWithdraw(body);
        if (w === null) return fail("bad_body");
        const t = decisionByBody.get(w.ref.body_sha256);
        if (t === undefined || t.kind !== "proof.publish" || t.seq !== w.ref.seq) return fail("unknown_target");
        if (t.status !== "applied" && !waiting(t, now)) return fail("unknown_target");
        return done("restraint", { kind: "proof_withdraw", publish: t.body_sha256, reason: w.reason });
      }
      case "case.close":
      case "case.downgrade": {
        const decision = readCaseDecision(header.kind, body, created);
        return decision === null ? fail("bad_body") : done("quiet", { kind: "case_decision", decision });
      }
      case "cluster.enrol": {
        const enrolment = readClusterEnrol(body);
        if (enrolment === null) return fail("bad_body");
        if (enrolled(enrolment.uid)) return fail("cluster_enrolled");
        if ([...clusters.values()].filter((c) => c.unenrolled_by === null).length >= MAX_CLUSTERS) {
          return fail("cluster_limit");
        }
        return done("root", { kind: "cluster_enrol", enrolment });
      }
      case "cluster.rekey": {
        const r = readClusterRekey(body);
        if (r === null) return fail("bad_body");
        if (!enrolled(r.uid)) return fail("cluster_unknown");
        return done("root", { kind: "cluster_rekey", ...r });
      }
      case "cluster.unenrol": {
        const u = readClusterUnenrol(body);
        if (u === null) return fail("bad_body");
        if (!u.uid.every(enrolled)) return fail("cluster_unknown");
        return done("standdown", { kind: "cluster_unenrol", uids: u.uid });
      }
      default:
        return fail("kind_not_in_kernel");
    }
  };

  // A suppression of one finding or a class acceptance. The class is the kernel's: a suppression is quiet.narrow below
  // CRITICAL and quiet at CRITICAL, a class is quiet. Never a rule no record may quiet; the end is required and
  // bounded; the effect's hashes and ceiling are recomputed (`exceptionHashes`).
  const classifyException = (header: BodyHeader, body: JsonObject): Classified => {
    const created = parseUtcSeconds(header.created);
    if (created === null) return fail("bad_body");
    const sup = header.kind === "suppress" ? readSuppress(body, created) : null;
    const acc = header.kind === "accept_class" ? readAcceptClass(body, created) : null;
    const bound = sup?.target ?? acc?.class ?? null;
    if (bound === null) return fail("bad_body");
    if (isNeverQuiet(bound.rule_id)) return fail("never_quiet");
    const cls = sup !== null ? quietClassFor(sup.target.max_severity) : "quiet";
    if (cls === null) return fail("bad_body");
    const expiresMs = sup?.expires_ms ?? acc?.expires_ms ?? 0;
    const maxMs = sup !== null ? suppressMaxMs(cls) : EXCEPTION_MAX_MS;
    if (expiresMs - created > maxMs) return fail("expires_too_long");
    // A rule with a floor row is held tighter still.
    const floored = floorRefusal(bound.rule_id, sup, expiresMs, created);
    if (floored !== null) return fail(floored);
    const signed = readEffect(body.effect);
    if (!signed.ok) return fail("bad_effect");
    const eff = checkEffect(signed.effect, {
      kind: header.kind as EffectKind,
      class: cls,
      ...exceptionHashes(bound),
    });
    if (eff !== null) return fail(eff);
    const quiet = quietBasisOf(signed.effect);
    if (quiet === null) return fail("bad_effect");
    const payload: Payload =
      sup !== null
        ? { kind: "suppress", suppress: sup, quiet }
        : { kind: "accept_class", accept: acc as AcceptClass, quiet };
    return { ok: true, cls, subject: null, facts: {}, revokes: [], payload, target: null };
  };

  // A pass.extend names a live pass (an applied accept_class, or an applied quieting change on a ceilinged row) and
  // the one finding it lets through; its class is that of a suppression of the finding.
  const classifyPassExtend = (e: Entry, body: JsonObject): Classified => {
    const finding = readPassExtend(body);
    const ref = finding === null ? null : readRef(body);
    if (finding === null || ref === null) return fail("bad_body");
    const t = decisionByBody.get(ref.body_sha256);
    if (t === undefined || t.seq !== ref.seq) return fail("unknown_target");
    const ceilinged = t.payload.kind === "policy" && t.payload.change.quiet !== undefined;
    if (
      t.status !== "applied" ||
      t.cls === "special" ||
      !passExtendTargetOk({ kind: t.kind, class: t.cls, ceilinged })
    ) {
      return fail("not_a_pass");
    }
    if (!passLive(t, e.c.lm)) return fail("not_a_pass");
    const cls = quietClassFor(finding.severity);
    if (cls === null) return fail("bad_body");
    const signed = readEffect(body.effect);
    if (!signed.ok) return fail("bad_effect");
    const eff = checkEffect(signed.effect, { kind: "pass.extend", class: cls, ...exceptionHashes(finding) });
    if (eff !== null) return fail(eff);
    return {
      ok: true,
      cls,
      subject: null,
      facts: {},
      revokes: [],
      payload: { kind: "pass_extend", target: t.body_sha256, finding },
      target: null,
    };
  };

  // A revoke ends a quieting decision, waiting or applied: restraint, it floats. Any other target is not this
  // kernel's to end by revoke (its own kind undoes it).
  const classifyRevoke = (body: JsonObject): Classified => {
    if (!ownFields(body, ["ref", "ref_body_c14n"])) return fail("bad_body");
    const ref = readRef(body);
    if (ref === null) return fail("bad_body");
    const t = decisionByBody.get(ref.body_sha256);
    if (t === undefined || t.seq !== ref.seq) return fail("unknown_target");
    if ((t.cls !== "quiet" && t.cls !== "quiet.narrow") || (t.status !== "open" && t.status !== "applied")) {
      return fail("not_quieting");
    }
    return {
      ok: true,
      cls: "restraint",
      subject: null,
      facts: {},
      revokes: [],
      payload: { kind: "revoke", target: t.body_sha256 },
      target: null,
    };
  };

  const classifyPolicy = (e: Entry, header: BodyHeader, body: JsonObject): Classified => {
    if (
      !ownFields(body, ["change", "effect", "reason"], ["expires", "member_deployment", "stack_deployment"]) ||
      !validMemberDeploymentField(header.kind, body) ||
      !validStackPolicyDeployment(body)
    )
      return fail("bad_body");
    if (!isText(body.reason, MAX_REASON_CHARS)) return fail("bad_body");
    const created = parseUtcSeconds(header.created);
    let expiresMs: number | undefined;
    if (Object.hasOwn(body, "expires")) {
      const x = typeof body.expires === "string" ? parseUtcSeconds(body.expires) : null;
      if (x === null || created === null || x <= created) return fail("bad_body");
      expiresMs = x;
    }
    const change = body.change;
    const key = isObject(change) && typeof change.key === "string" ? change.key : null;
    if (key === "agents.model_target" && !declares(rulesAt(), "model_target_v1")) return fail("unknown_key");
    let before: Json = null;
    if (key !== null) {
      const list = policyChanges.get(key);
      try {
        before = replayKey(
          key,
          (list ?? []).map((x) => x.change),
          fromLastModified(e.c.lm),
        ).value;
      } catch {
        // Not a policy key: evaluateChange names it.
        before = null;
      }
    }
    let verdict: ReturnType<typeof evaluateChange>;
    try {
      const at = e.c.lm;
      const noHolds = beforeDefend() ? [] : null;
      verdict = evaluateChange(change, before, {
        ...(key === "agents.model_target" && install !== null ? { modelAuthority: modelAuthorityOf(install) } : {}),
        assurance: assuranceFacts(keeperViews(roster, frozenAt(nowAt(at, cap))), at),
        at_ms: fromLastModified(at),
        scope: installScope(genesisFacts, install?.hub_account_id ?? null, noHolds),
        // Rule pack bodies by hash (`rules.vendor_pack`), as the release manifests arrive.
        bodies: (sha) => manifestBytes(input.trust.manifests, sha),
      });
    } catch {
      return fail("unknown_key");
    }
    if (!verdict.ok) return fail(verdict.reason);
    const signed = readEffect(body.effect);
    if (!signed.ok) return fail("bad_effect");
    const kind: EffectKind = "policy.change";
    const eff = checkEffect(signed.effect, {
      kind,
      class: verdict.class,
      before_sha256: verdict.before_sha256,
      after_sha256: verdict.after_sha256,
      ceilinged: verdict.row.ceiling === true,
    });
    if (eff !== null) return fail(eff);
    // A model choice is part of the signed revision chain and must survive later replays.
    if (key === "agents.model_target" && expiresMs !== undefined) return fail("expires_refused");
    const span = expiresMs === undefined || created === null ? null : Math.floor((expiresMs - created) / S);
    const exp =
      expiresMs === undefined && permanentEmberRetirement(verdict.change, verdict.class)
        ? null
        : checkPolicyExpiry(verdict.class, expiresMs !== undefined, verdict.expires, span);
    if (exp !== null) return fail(exp);
    const need = policyLicenseNeed(verdict.row, verdict.class, verdict.license_exempt);
    const status = licenseStatusAtRecord(installed, keysNow(), binding(), fromLastModified(e.c.lm));
    if (!licenseAdmits(need, status).ok) return fail("unlicensed");
    const basis = verdict.row.ceiling === true ? quietBasisOf(signed.effect) : null;
    const active: ActiveChange = {
      change: verdict.change,
      class: signed.effect.class as ActiveChange["class"],
      ...(expiresMs === undefined ? {} : { expires_ms: expiresMs }),
      ...(basis === null ? {} : { quiet: basis }),
      ...(verdict.row.replay === "signed_before" ? { before_sha256: verdict.before_sha256 } : {}),
    };
    return {
      ok: true,
      cls: verdict.class,
      subject: null,
      facts: { long: verdict.long, ...(verdict.away_end ? { away_end: true } : {}) },
      revokes: [],
      payload: { kind: "policy", key: verdict.change.key, change: active },
      target: null,
    };
  };

  // The genesis record at position 0, verified against what the reader saw (genesis.ts), then the founder enrolled.
  let genesisCause: FoldDegradedCause | null = null;
  const genesis = (e: Entry): "ok" | "unread" | "mismatch" => {
    const g = verifyGenesis({
      body_c14n: e.c.record.body_c14n,
      commitments: input.commitments,
      bucket: input.bucket,
      sts_account_id: input.sts_account_id,
      tampered: walk.tampered.some((t) => t.key === "r/000000000000.json"),
    });
    if (!g.ok) {
      // The owner address checks fail genesis by their words.
      const body = BODY_WORDS.find((r) => r === g.reason);
      if (body !== undefined) refuse(e, "genesis", body);
      genesisCause = g.reason;
      return g.reason === "commitment_unread" ? "unread" : "mismatch";
    }
    const { header, facts } = g;
    // A genesis declaring a fold rule this kernel does not know cannot found the install here: no later record
    // could be judged as its first approver signed.
    if (!foldRulesKnown(facts.release.fold_rules)) {
      genesisCause = "rules_unknown";
      return "mismatch";
    }
    const transcript = foundingTranscript(e.c.record);
    if (transcript !== null && (e.c.source !== "hub" || transcript.digest !== transcript.confirmation)) {
      genesisCause = "genesis_envelope";
      return "mismatch";
    }
    if (checkWindow(header, fromLastModified(e.c.lm)) !== null) {
      genesisCause = "genesis_window";
      return "mismatch";
    }
    if (checkEnvelope(e.c.record, "genesis", "special") !== null || !pairedEnrolment(e.c.record, header, facts)) {
      genesisCause = "genesis_envelope";
      return "mismatch";
    }
    install = {
      instance_id: header.instance_id,
      hub_account_id: header.hub_account_id,
      generation: header.generation,
      signing_rp_id: facts.signing_rp_id,
      signing_origin: facts.signing_origin,
      genesis_hash: e.hash,
      genesis_body_sha256: textSha256(e.c.record.body_c14n),
      genesis_lm: e.c.lm,
    };
    const r = foundRoster(
      lifecycle({ seq: 0, lm: e.c.lm, body_c14n: e.c.record.body_c14n, record: e.c.record }, null),
      enrolEnv(null, facts.release.fold_rules),
    );
    const lic =
      facts.license === null
        ? null
        : checkLicenseInstall(facts.license, keysNow(), header.hub_account_id, fromLastModified(e.c.lm));
    if (!r.ok || (lic !== null && !lic.ok)) {
      install = null;
      return "mismatch";
    }
    // A new generation carries the old generation's effective policy by its head hash (generation.ts): the old bucket
    // cut at that head, folded as it stood then. Unreadable is unread; anything else that does not match refuses.
    let oldChanges: Readonly<Record<string, readonly ActiveChange[]>> = {};
    if (facts.carry !== null) {
      const prev = input.previous ?? null;
      const own = prev === null ? null : previousGenesis(prev);
      if (prev === null || prev.hub === null || own === null) {
        install = null;
        return prev === null || prev.hub === null ? "unread" : "mismatch";
      }
      const cut = truncateToHead(prev, facts.carry, own.commitment);
      if (!cut.ok) {
        install = null;
        return cut.reason === "carry_unread" ? "unread" : "mismatch";
      }
      if (!Number.isSafeInteger(cut.head_lm) || cut.head_lm < 0 || cut.head_lm > MAX_UTC_MS) {
        install = null;
        return "mismatch";
      }
      const old = fold(
        { ...cut.input, trust: input.trust, sts_account_id: input.sts_account_id },
        { early: Math.floor(cut.head_lm / S) * S, late: Math.ceil(cut.head_lm / S) * S },
      );
      const judged = judgeCarry(old, facts.carry);
      if (!judged.ok) {
        install = null;
        return "mismatch";
      }
      oldChanges = judged.changes;
      carriedHead = facts.carry.head_sha256;
    }
    // Carried policy: each change judged by its row against the value before it, the genesis keys and the scope facts
    // at position 0, exactly as a `policy.change` would be, its class recomputed. One the row refuses, or that would
    // need an expiry (but the first generation's scope boundary), refuses the genesis by its word, never silently
    // dropped. Nothing was enrolled before genesis, so no hold is live.
    const carriedPolicy: ActiveChange[] = [];
    const firstGeneration = facts.carry === null;
    for (const change of facts.policy) {
      const before = replayKey(
        change.key,
        [...(oldChanges[change.key] ?? []), ...carriedPolicy.filter((x) => x.change.key === change.key)],
        fromLastModified(e.c.lm),
      ).value;
      let verdict: ReturnType<typeof evaluateChange>;
      try {
        const modelChoice = change.key === "agents.model_target";
        verdict =
          modelChoice && !declares(facts.release.fold_rules, "model_target_v1")
            ? { ok: false, reason: "unknown_key" }
            : evaluateChange(change as unknown as Json, before, {
                ...(modelChoice ? { modelAuthority: modelAuthorityOf(header) } : {}),
                assurance: assuranceFacts(keeperViews(r.roster), e.c.lm),
                at_ms: fromLastModified(e.c.lm),
                scope: installScope(facts, header.hub_account_id, firstGeneration ? [] : null),
                bodies: (sha) => manifestBytes(input.trust.manifests, sha),
              });
      } catch {
        verdict = { ok: false, reason: "unknown_key" };
      }
      const word = verdict.ok ? carriedQuietRefusal(change.key, verdict, firstGeneration) : verdict.reason;
      if (word !== null) {
        refuse(e, "genesis", word);
        install = null;
        return "mismatch";
      }
      if (!verdict.ok) return "mismatch";
      carriedPolicy.push({
        change: verdict.change,
        class: verdict.class,
        ...(verdict.row.replay === "signed_before" ? { before_sha256: verdict.before_sha256 } : {}),
      });
    }
    for (const change of [...Object.values(oldChanges).flat(), ...carriedPolicy]) {
      const list = policyChanges.get(change.change.key) ?? [];
      // A carried change takes effect at this generation's position 0. `carried_seq` is the position it held in the
      // generation just before, and 0 when that generation had itself carried it, so it names the record that made it
      // for one generation only. A `pass.extend` names a record of this generation, never a carried change.
      const { carried_seq: _prior, ...rest } = change;
      list.push({
        d: GENESIS_APPLIED,
        change: change.seq === undefined ? { ...rest, seq: 0 } : { ...rest, seq: 0, carried_seq: change.seq },
      });
      policyChanges.set(change.change.key, list);
    }
    if (facts.license !== null) installed.push({ text: facts.license, position: 0 });
    // A Defend choice genesis carries counts only with a Defend licence genesis also carries, as at its LastModified.
    genesisDefendLicensed = licenseAdmits(
      "defend",
      licenseStatusAtRecord(installed, keysNow(), binding(), fromLastModified(e.c.lm)),
    ).ok;
    roster = r.roster;
    quorums = facts.quorums;
    genesisFacts = facts;
    for (const p of facts.people) people.set(p.email_hmac, p);
    for (const c of facts.clusters) clusters.set(c.uid, { enrolment: c, unenrolled_by: null });
    // Genesis adopts the release it names: this folder's own when it runs it, else the archive's.
    const { version, release_sha256, kernel_sha256, seq } = facts.release;
    const held =
      input.trust.release?.release_sha256 === release_sha256
        ? { trust: ownHashes, guards: input.trust.release.guards ?? null }
        : archivedRelease(release_sha256);
    adopt({
      version,
      release_sha256,
      kernel_sha256,
      trust: held?.trust ?? null,
      guards: held?.guards ?? null,
      fold_rules: facts.release.fold_rules,
    });
    adoptBase = { version, release_sha256, seq, trust_paths: null, derived_sha256: null, params_sha256: null };
    // Genesis signs the install's past: every keeper parameter's value at A13.
    for (const p of facts.params) {
      if (!Object.hasOwn(STACK_TEMPLATES, p.stack)) continue;
      const stack = p.stack as StackKey;
      // "" is a carried value only where the signed value is itself empty: it then hashes to it.
      const shown = textSha256(p.shown) === p.value_sha256 ? p.shown : null;
      signedParams.set(paramId(stack, p.name), {
        stack,
        name: p.name,
        value: p.value_sha256,
        before: p.value_sha256,
        by: null,
        until: null,
        shown,
        before_shown: shown,
      });
    }
    // One co-founder invited at position 0; the invite lapses like any other (keepers.ts INVITE_MAX_MS).
    if (facts.invite !== null) {
      const created = parseUtcSeconds(header.created) ?? e.c.lm;
      roster = Object.freeze({
        ...roster,
        invites: Object.freeze([
          Object.freeze({
            seq: 0,
            body_sha256: textSha256(e.c.record.body_c14n),
            ...facts.invite,
            expires_ms: created + INVITE_MAX_MS,
            used: false,
          }),
        ]),
      });
    }
    noticeHold = facts.notice_hold;
    // A Witness in the hub account named by genesis is bound at position 0 (5).
    witness = facts.witness;
    witnessCarried = facts.witness !== null;
    // The channels genesis sealed (or its owner channel alone) are the effective set until a `witness.channels`.
    channels = genesisChannels(facts);
    recoveryLockDays = facts.recovery_lock_days;
    signedRecovery = facts.recovery_commitment;
    placement = {
      instance_id: header.instance_id,
      hub_account_id: header.hub_account_id,
      generation: header.generation,
      epoch: 1,
      epoch_root: e.hash,
    };
    join(e, "special");
    return "ok";
  };

  // A regenesis claim at its position (regenesis.ts): the code, the Witness's checkpoint, the ceremonies.
  const claimRecovery = (e: Entry, lm: number): Done => {
    const read = readRegenesis(e.c.record.body_c14n);
    if (read === null) return refuse(e, "regenesis", "bad_claim");
    const { claim } = read;
    const waitMs = recoveryLockDays * DAY_MS;
    // Judged on every fold, however old the claim: the signed commitment and the used codes always. Age never skips
    // the code check. A claim that fails it, or its ceremonies, has no place in the chain.
    const why = judgeClaimCode({ claim, signed: signedRecovery, used: usedCodes });
    if (why !== null) return refuse(e, "regenesis", why);
    const dry = foundRegenesis(
      roster,
      lifecycle({ seq: e.c.seq, lm, body_c14n: e.c.record.body_c14n, record: e.c.record }, null),
      enrolEnv(),
    );
    if (!dry.ok) return refuse(e, "regenesis", dry.reason);
    const read2 = readBody(e.c.record.body_c14n);
    if (!read2.ok) return refuse(e, "regenesis", "bad_claim");
    // The hub tag and Witness gate the claim through maturity. The fold reads them only as they stand now, so a
    // refusal here is the claim's alone: it keeps its place, records linked after it still link and apply, a veto still
    // lands on it and its code is spent. The view lists it refused while it is still live.
    const gate = judgeClaimGates({
      claim,
      record: { seq: e.c.seq, hash: e.hash },
      commitments: input.commitments,
      witness_bound: witness !== null,
      checkpoint: checkpoint(),
      lm: fromLastModified(lm),
    });
    usedCodes.add(claim.commitment);
    const d: Decision = {
      idx: decisions.length,
      source: e.c.source,
      seq: e.c.seq,
      lm,
      body_c14n: e.c.record.body_c14n,
      body_sha256: e.body_sha256,
      header: read2.header,
      body: read2.body,
      record: e.c.record,
      kind: "regenesis",
      cls: "special",
      hash: e.hash,
      author: claim.keeper_id,
      author_credential: "",
      subject: null,
      frozen_may_sign: false,
      facts: {},
      revokes: [],
      payload: { kind: "regenesis", commitment: claim.commitment, carry: claim.carry },
      signers: [],
      count: { counted: [], refused: [], need: { available: true, need: 0, solo: false, census: 0 }, met: true },
      active_ms: lm,
      lock_s: waitMs / S,
      vetoes: [],
      withdrawals: [],
      not_before_ms: undefined,
      status: "open",
      effective_at: undefined,
      failed: undefined,
      ...(gate === null ? {} : { gate }),
      ...(rulesAt().length === 0 ? {} : { rules: rulesAt() }),
    };
    decisions.push(d);
    decisionByBody.set(e.body_sha256, d);
    join(e, "special");
    return mature(nowAt(lm, cap));
  };

  const walkOne = (e: Entry): Done => {
    hooks?.check?.();
    const { c } = e;
    const lm = c.lm;
    const atPos = nowAt(lm, cap);
    // A drained copy of a mailbox record joins the chain at its position; its effect has already applied.
    const seenFrom = acceptedBodies.get(e.body_sha256);
    if (c.source === "mailbox" && seenFrom !== undefined) return DONE;
    const read = readBody(c.record.body_c14n);
    if (!read.ok) return refuse(e, null, read.reason);
    const { header, body } = read;
    const kind = header.kind;
    if (kind === "genesis") return refuse(e, kind, "genesis_position");
    if (placement === null) return refuse(e, kind, "wrong_epoch");
    const placed = checkPlacement(header, placement);
    if (placed !== null) return refuse(e, kind, placed);
    // A mailbox record floats or it is nothing.
    if (c.source === "mailbox" && linkKindOf(header) !== "anchor") return refuse(e, kind, "link_kind_mismatch");
    // Replays are named before any kind rule runs, so a copy can never raise a key alarm or move a counter.
    if (refusedBodies.has(e.body_sha256)) return refuse(e, kind, "refused_before");
    if (seenFrom === "hub") return refuse(e, kind, "replay");
    if (seenFrom === "mailbox") {
      // The notary drained this mailbox record into the hub. Its window was judged on the mailbox LastModified and its
      // signature there; the hub copy must carry exactly the same signatures and a link valid at its position.
      const meta = acceptedMeta.get(e.body_sha256);
      if (meta === undefined) return refuse(e, kind, "replay");
      const link = checkLink(header, meta.cls, chain);
      if (link !== null) return refuse(e, kind, link);
      if (!sameSig(meta.sig, c.record.sig) || !sameSig(meta.cosig, c.record.cosig)) return refuse(e, kind, "replay");
      return join(e);
    }

    const claimedCred = c.record.sig === undefined ? null : findCredential(c.record.sig.credential_id);
    const claimed: Signer | null =
      c.record.sig === undefined || claimedCred === null
        ? null
        : { keeper_id: claimedCred.keeper, credential_id: c.record.sig.credential_id };
    // keeper.accept has no class of its own (special): its kind rules run at its position below.
    const cl: Classified =
      kind === "keeper.accept" || kind === "regenesis"
        ? { ok: true, cls: "root", subject: null, facts: {}, revokes: [], payload: { kind: "none" }, target: null }
        : classify(e, header, body, claimed);
    if (!cl.ok) return refuse(e, kind, cl.reason);
    const cls: KindClass = kind === "keeper.accept" || kind === "regenesis" ? "special" : cl.cls;

    const link = checkLink(header, cls, chain);
    if (link !== null) return refuse(e, kind, link);
    if (checkWindow(header, fromLastModified(lm)) !== null) return refuse(e, kind, "outside_window");
    if (checkEnvelope(c.record, kind, cls) !== null) return refuse(e, kind, "envelope_mismatch");
    if (!c.record.sig && !pairedEnrolment(c.record, header, genesisFacts)) return refuse(e, kind, "bad_signature");
    if (kind === "regenesis") return claimRecovery(e, lm);

    // keeper.accept carries no signature: the invite is its authority, and it applies at its position.
    if (kind === "keeper.accept") {
      const r = applyAccept(
        roster,
        lifecycle({ seq: c.seq, lm, body_c14n: c.record.body_c14n, record: c.record }, null),
        enrolEnv(lm),
      );
      if (!r.ok) return refuse(e, kind, r.reason);
      roster = r.roster;
      return join(e, "special");
    }

    // The author's signature, then a cosig on a stand-down.
    const sig = c.record.sig;
    if (sig === undefined) return refuse(e, kind, "envelope_mismatch");
    const v = verifySig(sig, c.record.body_c14n, lm, header.actor, header.created);
    if (!v.ok) return refuse(e, kind, v.reason);
    const author = v.signer.keeper_id;
    const frozen = frozenAt(atPos);
    const views = keeperViews(roster, frozen);
    let cosigned = false;
    let storeCosig: (() => void) | null = null;
    if (c.record.cosig !== undefined) {
      const cv = verifySig(c.record.cosig, c.record.body_c14n, lm, null, header.created);
      if (!cv.ok || cv.signer.keeper_id === author) return refuse(e, kind, "bad_cosig");
      const cosigner = views.find((k) => k.keeper_id === cv.signer.keeper_id);
      const cred = cosigner?.credentials.find((x) => x.credential_id === cv.signer.credential_id);
      if (cosigner?.state !== "confirmed" || cred?.state !== "live") return refuse(e, kind, "bad_cosig");
      cosigned = true;
      storeCosig = cv.store;
    }
    const accept = (): Done => {
      v.store();
      storeCosig?.();
      return join(e, cls);
    };

    // Cancel all waiting: every record of the signer's keeper still waiting at this position ends (sologuards.ts).
    if (kind === "withdraw" && cl.target === null) {
      const q = countQuorum({
        kind,
        cls: "restraint",
        author,
        subject: null,
        signers: [v.signer],
        keepers: views,
        frozen_may_sign: true,
        configured: quorums,
      });
      if (q.refused[0] !== undefined) return refuse(e, kind, q.refused[0].reason);
      for (const d of decisions) {
        if (mayWithdraw({ author: d.author, signer_keeper: author }) && waiting(d, atPos, lm)) {
          d.withdrawals.push(lm);
        }
      }
      accept();
      return mature(atPos);
    }

    // Approvals, withdraws, vetoes and countermands act on their target and are not decisions themselves.
    if (kind === "approve" || kind === "withdraw" || kind === "veto") {
      const d = cl.target as Decision;
      const open = waiting(d, atPos, lm);
      if (kind === "approve") {
        if (!open || d.active_ms !== null) return refuse(e, kind, "target_not_pending");
        const count = countQuorum({
          kind: d.kind,
          cls: d.cls as AuthorityClass,
          author: d.author,
          subject: d.subject,
          signers: [...d.signers, v.signer],
          keepers: views,
          frozen_may_sign: d.frozen_may_sign,
          configured: quorums,
          floor: recordFloor(d.kind, d.cls, d.lm, d.payload, d.facts, views),
        });
        const mine = count.refused.find((r) => r.index === d.signers.length);
        if (mine !== undefined) return refuse(e, kind, mine.reason);
        if (!count.need.available) return refuse(e, kind, "no_keepers");
        d.signers = [...d.signers, v.signer];
        d.count = count;
        if (count.met) {
          d.active_ms = Math.max(lm, d.lm);
          d.lock_s = lockFor(d, count.need.available && count.need.solo);
        }
        accept();
        return mature(atPos);
      }
      if (kind === "withdraw") {
        if (!mayWithdraw({ author: d.author, signer_keeper: author })) return refuse(e, kind, "not_author");
        const standdown = standdownByBody.get(d.body_sha256);
        const until = standdown && d.status === "applied" ? soloWithdrawalUntil(standdown) : null;
        if (!open && (until === null || lm < d.lm || lm >= until)) return refuse(e, kind, "target_not_pending");
        const q = countQuorum({
          kind,
          cls: "restraint",
          author,
          subject: null,
          signers: [v.signer],
          keepers: views,
          frozen_may_sign: true,
          configured: quorums,
        });
        if (q.refused[0] !== undefined) return refuse(e, kind, q.refused[0].reason);
        d.withdrawals.push(lm);
        return accept();
      }
      // veto: a stand-down against a pending record (restraint when the target is a regenesis claim).
      if (!(d.kind === "regenesis" || (d.cls !== "special" && classRule(d.cls).veto))) {
        return refuse(e, kind, "not_vetoable");
      }
      if (!open) return refuse(e, kind, "target_not_pending");
      const vq = countQuorum({
        kind,
        cls: cl.cls,
        author,
        subject: null,
        signers: [v.signer],
        keepers: views,
        frozen_may_sign: frozenMaySign({ kind, target_regenesis: d.kind === "regenesis" }),
        configured: quorums,
        floor: floorFor(kind, cl.cls, lm),
      });
      if (vq.refused[0] !== undefined) return refuse(e, kind, vq.refused[0].reason);
      if (cl.cls === "standdown") {
        const sdErr = standdownChecks("veto", d.body_sha256, author, lm);
        if (sdErr !== null) return refuse(e, kind, sdErr);
      }
      const counts = vetoCounts({
        kind: d.kind,
        cls: d.cls,
        signer_keeper: author,
        signer_credential: v.signer.credential_id,
        subject: d.subject,
        revokes: d.revokes,
      });
      if (counts) d.vetoes.push(lm);
      addStanddown("veto", cl.cls, author, lm, e.body_sha256, cosigned, d.body_sha256, counts ? d : null);
      return accept();
    }

    if (kind === "countermand") {
      const sd = cl.target as Standdown;
      if (sd.withdrawals.length > 0) return refuse(e, kind, "not_a_standdown");
      // Owner ruling I4: the keeper of a frozen credential cannot countermand its freeze, with any key.
      if (sd.kind === "credential.freeze" && sd.freeze_of !== null && sd.freeze_of.owner === author) {
        return refuse(e, kind, "keeper_of_frozen");
      }
      const q = countQuorum({
        kind,
        cls: "countermand",
        author,
        subject: null,
        signers: [v.signer],
        keepers: views,
        frozen_may_sign: false,
        configured: quorums,
      });
      if (q.refused[0] !== undefined) return refuse(e, kind, q.refused[0].reason);
      const record: StanddownRecord = {
        kind: sd.kind,
        cls: sd.cls,
        author: sd.author,
        lm: sd.lm,
        cosigned: sd.cosigned,
        repeat_of_countermanded: sd.repeat_of_countermanded,
        target: sd.target,
      };
      const j = judgeCountermand(record, { signer_keeper: author, lm }, sd.countermanded_at !== null);
      if (!j.ok) return refuse(e, kind, j.reason);
      sd.countermanded_at = lm;
      const restore = countermandRestores(record, lm);
      if (restore.restore === "relock" && sd.veto_of !== null) {
        const target = sd.veto_of;
        const at = target.vetoes.indexOf(sd.lm);
        if (at >= 0) target.vetoes.splice(at, 1);
        target.not_before_ms = Math.max(target.not_before_ms ?? 0, restore.not_before_ms);
      } else if (restore.restore === "freeze_lifts" && sd.freeze_of !== null) {
        sd.freeze_of.lifted_at = lm;
      } else if (restore.restore === "enrol_restores") {
        // Only what this stand-down ended comes back: a cluster enrolled again since keeps its new enrolment.
        for (const uid of restore.uids) {
          const c = clusters.get(uid);
          if (c !== undefined && c.unenrolled_by === sd.body_sha256) c.unenrolled_by = null;
        }
      }
      accept();
      return mature(atPos);
    }

    // A decision.
    const subject = cl.subject;
    if (kindSpec(kind).acts_on_keeper !== (subject !== null)) return refuse(e, kind, "bad_body");
    const adm = admitDecision({
      kind,
      cls: cl.cls,
      author,
      subject,
      signer: v.signer,
      target_quieting: cl.payload.kind === "revoke",
      own_credential: kind === "credential.revoke" && body.credential_id === v.signer.credential_id,
      views,
      quorums,
      floor: recordFloor(kind, cl.cls, lm, cl.payload, cl.facts, views),
      at: fromLastModified(lm),
      censusDrops,
    });
    if (!adm.ok) return refuse(e, kind, adm.reason);
    const count = adm.count;
    const withdrawals: number[] = [];
    if (cl.cls === "standdown") {
      const unenrol = cl.payload.kind === "cluster_unenrol" ? cl.payload.uids : null;
      const ended = cl.payload.kind === "order_end" ? cl.payload.order : null;
      const target =
        cl.payload.kind === "freeze"
          ? cl.payload.credential_id
          : unenrol !== null
            ? unenrolTarget({ uid: unenrol })
            : (ended ?? "defend");
      const sdKind: StanddownKind =
        kind === "credential.freeze"
          ? "credential.freeze"
          : unenrol !== null
            ? "cluster.unenrol"
            : ended !== null
              ? "defend.order_end"
              : "defend.pause";
      const sdErr = standdownChecks(sdKind, target, author, lm);
      if (sdErr !== null) return refuse(e, kind, sdErr);
      // At most two clusters per keeper in 24 hours unless a second keeper cosigned (I10).
      if (unenrol !== null) {
        const prior = standdowns
          .filter((x) => x.kind === "cluster.unenrol")
          .map((x) => ({ author: x.author, lm: x.lm, cosigned: x.cosigned, count: x.target.split(",").length }));
        if (!unenrolCapOk(prior, { author, lm, cosigned, count: unenrol.length }))
          return refuse(e, kind, "unenrol_cap");
      }
      addStanddown(
        sdKind,
        "standdown",
        author,
        lm,
        e.body_sha256,
        cosigned,
        target,
        null,
        count.need.census === 1,
        withdrawals,
      );
    }
    const d: Decision = {
      idx: decisions.length,
      source: c.source,
      seq: c.seq,
      lm,
      body_c14n: c.record.body_c14n,
      body_sha256: e.body_sha256,
      header,
      body,
      record: c.record,
      kind,
      cls: cl.cls,
      hash: c.source === "hub" ? e.hash : "",
      author,
      author_credential: v.signer.credential_id,
      subject,
      frozen_may_sign: adm.frozen_may_sign,
      facts: cl.facts,
      revokes: cl.revokes,
      payload: cl.payload,
      signers: [v.signer],
      count,
      active_ms: count.met ? lm : null,
      lock_s: 0,
      vetoes: [],
      withdrawals,
      not_before_ms: undefined,
      status: "open",
      effective_at: undefined,
      failed: undefined,
      ...(rulesAt().length === 0 ? {} : { rules: rulesAt() }),
    };
    if (count.met) d.lock_s = lockFor(d, count.need.available && count.need.solo);
    // At most five waiting non-restraint records per keeper (sologuards.ts); a sixth is refused.
    if (countsAsWaiting(d.cls) && waiting(d, atPos)) {
      let n = 0;
      for (const x of decisions) if (x.author === author && countsAsWaiting(x.cls) && waiting(x, atPos)) n += 1;
      if (pendingCapReached(n)) return refuse(e, kind, "pending_cap");
    }
    decisions.push(d);
    decisionByBody.set(e.body_sha256, d);
    accept();
    return mature(atPos);
  };

  // A stand-down needs a live key (a frozen key never stands down; countQuorum has refused it already) and at most
  // two consecutive by one keeper on one subject in 24 hours.
  const standdownChecks = (kind: StanddownKind, target: string, author: string, lm: number): FoldRefusal | null => {
    const prior = standdowns
      .filter((s) => s.cls === "standdown")
      .map((s) => ({ author: s.author, kind: s.kind, target: s.target, lm: s.lm }));
    const r = checkStanddownRepeat(prior, { author, kind, target, lm });
    return r.ok ? null : "standdown_repeat";
  };

  const addStanddown = (
    kind: StanddownKind,
    cls: AuthorityClass,
    author: string,
    lm: number,
    bodySha: string,
    cosigned: boolean,
    target: string,
    vetoOf: Decision | null,
    solo = false,
    withdrawals: number[] = [],
  ): void => {
    const repeat = standdowns.some((s) => s.kind === kind && s.target === target && s.countermanded_at !== null);
    const sd: Standdown = {
      kind,
      solo,
      withdrawals,
      cls,
      author,
      lm,
      body_sha256: bodySha,
      cosigned,
      repeat_of_countermanded: repeat,
      target,
      veto_of: vetoOf,
      freeze_of: null,
      countermanded_at: null,
    };
    standdowns.push(sd);
    standdownByBody.set(bodySha, sd);
  };

  // -------------------------------------------------------------------------------------------------------------
  // The walk.

  const entry = (c: Candidate): Entry => ({
    c,
    body_sha256: textSha256(c.record.body_c14n),
    hash: hexOf(sha256(c.raw)),
  });

  const hub = walk.hub.map(entry);
  const mailbox = walk.mailbox.map(entry);
  mailboxSeen = mailbox.length;
  let status: FoldState["status"] = "folded";
  const first = hub[0];
  if (walk.degraded === "unread" || walk.degraded === "flood") {
    status = hub.length === 0 ? "awaiting_genesis" : "folded";
  } else if (first === undefined) {
    if (walk.unfetchable_seq === 0) {
      degraded = degraded ?? "unfetchable";
      degradedCause = degradedCause ?? "unfetchable";
    } else if (
      walk.unfetchable_seq === null &&
      walk.strays.every((s) => s.source === "mailbox") &&
      walk.tampered.length === 0
    ) {
      status = "awaiting_genesis";
      alarm("AUTHORITY_AWAITING_GENESIS");
    } else {
      degraded = "genesis_mismatch";
      degradedCause = walk.tampered.length > 0 ? "genesis_tampered" : "genesis_absent";
      alarm("AUTHORITY_GENESIS_MISMATCH");
    }
  } else {
    const g = first.c.seq === 0 ? genesis(first) : "mismatch";
    if (g === "unread") {
      degraded = "unread";
      degradedCause = genesisCause ?? "commitment_unread";
      alarm("AUTHORITY_UNREAD");
    } else if (g === "mismatch") {
      degraded = "genesis_mismatch";
      degradedCause = first.c.seq === 0 ? (genesisCause ?? "bad_genesis") : "genesis_not_at_zero";
      alarm("AUTHORITY_GENESIS_MISMATCH");
    }
  }
  if (install !== null) {
    let m = 0;
    for (const e of hub.slice(1)) {
      while (m < mailbox.length && (mailbox[m] as Entry).c.lm < e.c.lm) {
        const me = mailbox[m] as Entry;
        mature(nowAt(me.c.lm, cap));
        walkOne(me);
        m += 1;
      }
      mature(nowAt(e.c.lm, cap));
      walkOne(e);
    }
    for (; m < mailbox.length; m += 1) {
      const me = mailbox[m] as Entry;
      mature(nowAt(me.c.lm, cap));
      walkOne(me);
    }
  }

  // -------------------------------------------------------------------------------------------------------------
  // The state at `now`.

  if (install !== null) mature(cap);

  // The Witness: silent when no verified checkpoint is newer than 30 minutes; disagreeing when it names a different
  // record at a position this fold accepted.
  if (witness !== null) {
    const cp = checkpoint();
    if (cp === null || cp.at < now.early - WITNESS_SILENT_MS) alarm("WITNESS_SILENT");
    // `last` is assigned inside the walk's closures; read it through its declared type.
    const head = last as LinkTarget | null;
    if (cp !== null && head !== null && cp.head_seq <= head.seq && acceptedBySeq.get(cp.head_seq) !== cp.head_hash) {
      disagree();
    }
  }
  const skew = new Set<NowQuestion>();
  const seqOf = (d: Decision): { seq?: number } => (d.seq === null ? {} : { seq: d.seq });
  const countermandable = (s: Standdown): boolean =>
    s.cls === "standdown" &&
    !s.cosigned &&
    !s.repeat_of_countermanded &&
    s.countermanded_at === null &&
    s.withdrawals.length === 0;
  const restorable = (d: Decision): { restorable_until_ms?: number } => {
    const veto = standdowns.find((s) => s.veto_of === d && countermandable(s));
    return veto === undefined ? {} : { restorable_until_ms: veto.lm + timing("countermand_window_s") * S };
  };
  const decisionViews: DecisionView[] = decisions.map((d) => {
    let s: LockState | null = null;
    if (d.status === "open") {
      s =
        d.kind === "install.decommission"
          ? removalTiming(d, now, isSolo(d), holding).state
          : lockState(holding ? { ...lockInput(d, now), degraded: true } : lockInput(d, now), now);
      for (const q of s.skew) skew.add(q);
    }
    const held = s !== null && s.state === "applied";
    const status: DecisionStatus =
      d.cls === "standdown" && d.withdrawals.length > 0
        ? "withdrawn"
        : d.status === "applied" || d.status === "failed" || d.status === "ended"
          ? d.status
          : s === null
            ? "pending"
            : held
              ? "locked"
              : s.state;
    if (d.kind === "regenesis") {
      if (status === "pending" || status === "locked") alarm("AUTHORITY_RECOVERY_PENDING", seqOf(d));
      // A live claim the hub tag or the Witness refuses at this fold is listed refused too (AUTHORITY_RECOVERY_REFUSED
      // below); a vetoed or voided one is over and needs no gate.
      if (d.gate !== undefined && (status === "pending" || status === "locked")) {
        refused.push(
          Object.freeze({
            source: d.source,
            seq: d.seq,
            lm: d.lm,
            body_sha256: d.body_sha256,
            kind: "regenesis" as const,
            reason: d.gate,
          }),
        );
      }
      if (status === "applied") alarm("AUTHORITY_RECOVERED", seqOf(d));
      if (
        (status === "vetoed" || status === "void") &&
        d.payload.kind === "regenesis" &&
        input.commitments.recovery === d.payload.commitment
      ) {
        alarm("AUTHORITY_RECOVERY_VETOED", seqOf(d));
      }
    }
    const need = d.count.need.available ? d.count.need.need : 0;
    return Object.freeze({
      source: d.source,
      seq: d.seq,
      lm: d.lm,
      body_sha256: d.body_sha256,
      kind: d.kind,
      cls: d.cls,
      author: d.author,
      subject: d.subject,
      counted: Object.freeze([...d.count.counted]),
      need,
      solo: d.count.need.available && d.count.need.solo,
      active_ms: d.active_ms,
      lock_s: d.lock_s,
      status,
      ...(d.effective_at !== undefined
        ? { effective_at: d.effective_at }
        : s !== null && (s.state === "locked" || s.state === "applied")
          ? { effective_at: s.effective_at }
          : {}),
      ...(s !== null && s.state === "locked" ? { apply_at: s.apply_at } : {}),
      ...(d.payload.kind === "alert_test" ? { alert_test: d.payload.route } : {}),
      ...(held && heldByNotice(d, now) ? { notice_held: true } : {}),
      ...(needsNotice(d, isSolo(d)) && d.status === "open" ? { notice_sent: noticeAt(d) !== null } : {}),
      ...(status === "vetoed" ? restorable(d) : {}),
      ...(d.failed === undefined ? {} : { failed: d.failed }),
      ...(d.payload.kind === "policy" && d.payload.change.expires_ms !== undefined
        ? { expires_ms: d.payload.change.expires_ms }
        : {}),
      ...(d.payload.kind === "defend_prepare" ? { defend_preparation_expires_ms: d.payload.expires_ms } : {}),
      ...(d.payload.kind === "defend_enable" && d.payload.activation_expires_ms !== undefined
        ? { defend_activation_expires_ms: d.payload.activation_expires_ms }
        : {}),
      ...(d.payload.kind === "pass_extend"
        ? { extension: { pass: d.payload.target, finding_id: d.payload.finding.id } }
        : {}),
      // A sole approver's viewer is named, and so mailed, only once the Witness has told the owner.
      ...(d.payload.kind === "people" &&
      d.payload.set.role === "viewer" &&
      !(isSolo(d) && witness !== null && noticeAt(d) === null)
        ? { reader: d.payload.set }
        : {}),
    });
  });

  // Distribution: signed parameter values at `now`, standing decommissions, and why distribution adoptions wait the
  // widening floor row (`root.long`: 24 hours with one approver, 1 hour with two).
  const installRecords = (): InstallRecords => {
    const params: InstallParamValue[] = [];
    for (const p of signedParams.values()) {
      const endedAt = p.until !== null && now.late >= p.until ? p.until : null;
      params.push(
        Object.freeze({
          stack: p.stack,
          name: p.name,
          value_sha256: endedAt !== null ? p.before : p.value,
          by: endedAt !== null ? null : p.by,
          until_ms: endedAt !== null ? null : p.until,
          shown: endedAt !== null ? p.before_shown : p.shown,
          ...(endedAt !== null ? { reverted_at_ms: endedAt } : {}),
        }),
      );
    }
    const decommissions: DecommissionView[] = [];
    const widens: Record<string, readonly AdoptWidening[]> = {};
    for (const d of decisions) {
      if (d.payload.kind === "adopt" && d.payload.widens.length > 0) widens[d.body_sha256] = d.payload.widens;
      if (d.payload.kind !== "decommission") continue;
      const view = decisionViews.find((v) => v.body_sha256 === d.body_sha256);
      if (view === undefined) continue;
      let window: { from_ms: number; until_ms: number } | null = null;
      if (view.status === "applied" && view.effective_at !== undefined) {
        window = decommissionWindow(
          d.payload.decommission,
          view.effective_at,
          FLOORS.install.decommission_effect_max_s,
        );
      } else if (view.status !== "pending" && view.status !== "locked") {
        continue;
      }
      decommissions.push(
        Object.freeze({
          body_sha256: d.body_sha256,
          seq: d.seq,
          release_sha256: d.payload.decommission.release_sha256,
          ...(d.payload.decommission.stack_digest === undefined
            ? {}
            : {
                stack_digest: d.payload.decommission.stack_digest,
                stack_targets: d.payload.decommission.stack_targets,
              }),
          reason: d.payload.decommission.reason,
          status: decommissionStatus(window, now),
          from_ms: window?.from_ms ?? null,
          until_ms: window?.until_ms ?? null,
          effective_at_ms: view.effective_at ?? null,
        }),
      );
    }
    const adoptions: AdoptionView[] = [];
    const g = genesisFacts as GenesisFacts | null;
    if (g !== null) {
      adoptions.push(
        Object.freeze({
          body_sha256: null,
          seq: 0,
          version: g.release.version,
          release_sha256: g.release.release_sha256,
          release_seq: g.release.seq,
          rollback: false,
          below_floor: false,
          lane: "effective" as const,
          active_ms: null,
          effective_at: null,
        }),
      );
    }
    for (const d of new Set([...appliedAdoptions, ...decisions])) {
      if (d.payload.kind !== "adopt") continue;
      const view = decisionViews.find((v) => v.body_sha256 === d.body_sha256);
      // A matured adoption that waits for its notice is shown locked, so an applied one is always in force.
      if (view?.status !== "applied" && view?.status !== "locked") continue;
      const effective = view.status === "applied";
      adoptions.push(
        Object.freeze({
          body_sha256: d.body_sha256,
          seq: view.seq,
          version: d.payload.release.version,
          release_sha256: d.payload.release.release_sha256,
          release_seq: d.payload.base.seq,
          rollback: d.payload.rollback,
          below_floor: d.payload.below_floor,
          lane: effective ? ("effective" as const) : ("active" as const),
          active_ms: view.active_ms,
          effective_at: effective ? (view.effective_at ?? null) : null,
        }),
      );
    }
    return Object.freeze({
      params: Object.freeze(params),
      decommissions: Object.freeze(decommissions),
      adopt_widens: Object.freeze(widens),
      adoptions: Object.freeze(adoptions),
      // Anyone who may write the mailbox can leave a record there, so only an accepted one of those counts.
      settings: Object.freeze(
        settings
          .filter(({ e }) => e.c.source === "hub" || acceptedBodies.has(e.body_sha256))
          .map(({ named, in_force }) => Object.freeze({ named, in_force })),
      ),
    });
  };

  const freezeViews: FreezeState[] = freezes.map((f) => {
    const a = freezeInForce({ lm: f.lm, lifted_at: f.lifted_at }, now);
    if (a.decisive) skew.add("freeze_lapsed");
    return Object.freeze({ ...f, in_force: a.in_force });
  });

  const policy: Record<string, Json> = {};
  for (const [key, list] of policyChanges) {
    const live = list.filter((x) => x.d.status === "applied").map((x) => x.change);
    // Quiet ends early: a change's expiry is judged on the late reading.
    policy[key] = replayKey(key, live, fromLastModified(now.late)).value;
  }

  const lic = licenseStatus(installed, keysNow(), binding(), now);
  for (const q of lic.decisive) skew.add(q);
  if (skew.size > 0) alarm("CLOCK_SKEW_DECISIVE", { questions: Object.freeze([...skew].sort()) });

  const adoptedNow = adopted as AdoptedRelease | null;
  const runningKernel = input.trust.release?.kernel_sha256;
  // A folder that does not know the release it runs takes its guarded code to be the adopted one, as it does its kernel.
  const runningGuards =
    input.trust.release === undefined ? (adoptedNow?.guards ?? null) : (input.trust.release.guards ?? null);
  const trustCurrent =
    adoptedNow !== null &&
    adoptedNow.trust !== null &&
    ownHashes !== null &&
    TRUST_FILES.every((f) => adoptedNow.trust?.[f] === ownHashes[f]) &&
    (runningKernel === undefined || runningKernel === adoptedNow.kernel_sha256) &&
    guardsCurrent(adoptedNow.guards, runningGuards);
  let trustDeltaNow: TrustDelta | null = null;
  if (adoptedNow !== null && adoptedNow.trust !== null) {
    const from = resolveTrust(adoptedNow.trust, own);
    if (from !== null) {
      trustDeltaNow = trustDelta(from, own, {
        adopted: adoptedNow.kernel_sha256,
        next: runningKernel ?? adoptedNow.kernel_sha256,
        guards: { adopted: adoptedNow.guards, next: runningGuards },
      });
    }
  }
  if (adoptedNow !== null && !trustCurrent) alarm("RELEASE_NOT_ADOPTED");
  // A refused regenesis claim pages for the longest wait any claim may ask for: someone who can write the hub chain
  // tried to recover, and keepers should know while such a claim could still have been waiting.
  const refusedClaimWindowMs = RECOVERY_LOCK_DAYS.max * DAY_MS + timing("settle_s") * S;
  for (const r of refused) {
    if (r.kind !== "regenesis" || r.lm + refusedClaimWindowMs <= now.early) continue;
    alarm("AUTHORITY_RECOVERY_REFUSED", r.seq === null ? {} : { seq: r.seq });
  }
  if (effective.distrust.length > 0) alarm("KEEPER_KEY_DISTRUST_PENDING");
  // Every record waiting out a solo lock is reported, so one keeper's waiting change is never silent (solo.ts).
  let soloPending = 0;
  for (const d of decisions) {
    if (d.status !== "open" || d.active_ms === null || !isSolo(d)) continue;
    const st = lockState(lockInput(d, now), now).state;
    if (st !== "locked" && !(st === "applied" && heldByNotice(d, now))) continue;
    soloPending += 1;
    alarm("AUTHORITY_SOLO_PENDING", d.seq === null ? {} : { seq: d.seq });
  }

  // AUTHORITY_BELOW_QUORUM (findings): only on a fall below the signed posture. Genesis and `quorum.set` never sign a
  // configured quorum above the census, so a census below one is a fall; so is a census of zero at the signed authority
  // key floor (that class is unavailable until a key is added or the floor lowered). One keeper under a posture of one
  // is the chosen posture, never a finding.
  if (install !== null && degraded === null) {
    const views = keeperViews(roster, frozenAt(now));
    const k = census(views);
    const atFloor = censusAtFloor(
      assuranceFacts(views, now.early).keepers,
      effectiveFloor("authority", policyAt(now.early)),
    );
    if (CONFIGURED_CLASSES.some((c) => quorums[c] > k) || atFloor === 0) alarm("AUTHORITY_BELOW_QUORUM");
  }
  const named = install !== null && degraded === null && witness !== null ? checkpoint() : null;
  const genesisWitnessNow: GenesisWitness =
    install === null || degraded !== null ? "waiting" : genesisWitness(witnessCarried, named);
  // AUTHORITY_NEW_GENERATION (high) names the old generation's head this generation carried policy from.
  const headNow = carriedHead as string | null;
  if (headNow !== null && install !== null && degraded === null) {
    alarm("AUTHORITY_NEW_GENERATION", { seq: 0, head: headNow });
  }
  // AUTHORITY_GENESIS (info) names every choice genesis carried, in fixed words.
  // `genesisFacts` is assigned inside the walk's closures; read it through its declared type.
  const facts0 = genesisFacts as GenesisFacts | null;
  const carriedNow = install !== null && degraded === null ? facts0 : null;
  if (carriedNow !== null) alarm("AUTHORITY_GENESIS", { carried: carriedChoices(carriedNow) });
  // The founder's A17 terminal readback, recorded with the operator's own session as the hub role's tag and bound to
  // this genesis by its hash (genesiscarry.ts `a17ReadbackRecord`). No ledger record can stand in for it.
  const installNow = install as InstallFacts | null;
  const adoptionReview = (): Pick<FoldState, "adoption_review"> => {
    if (installNow === null || degraded !== null) return {};
    const kind = "release.adopt";
    const cls = "root";
    const lm = now.early;
    const k = census(keeperViews(roster, frozenAt(now)), null, floorFor(kind, cls, lm));
    const need = quorumNeed(kind, cls, k, quorums);
    if (!need.available) return {};
    const lock_s = lockFor({ kind, cls, lm, facts: { long: true }, header: installNow }, need.solo);
    return { adoption_review: Object.freeze({ lock_s, quorum: need.need, keepers: k, solo: need.solo }) };
  };
  const removalReview = (): Pick<FoldState, "removal_review"> => {
    if (installNow === null || degraded !== null || holding) return {};
    const kind = "install.decommission";
    const cls = "root";
    const lm = now.early;
    const keepers = census(keeperViews(roster, frozenAt(now)), null, floorFor(kind, cls, lm));
    const need = quorumNeed(kind, cls, keepers, quorums);
    if (!need.available) return {};
    const project = (solo: boolean, pending?: Decision): RemovalProjection => {
      const placed = pending?.lm ?? lm;
      const preview = { kind, cls, lm: placed, facts: pending?.facts ?? {}, header: installNow } as const;
      const seconds = lockFor(preview, solo);
      const d = {
        ...preview,
        lock_s: seconds,
        active_ms: Math.max(placed, lm),
        source: "hub",
        vetoes: pending?.vetoes ?? [],
        withdrawals: pending?.withdrawals ?? [],
        not_before_ms: pending?.not_before_ms,
        hash: pending?.hash ?? "",
      } as const;
      const timing = removalTiming(d, now, solo);
      const baseline = solo
        ? soloLockSeconds(kind, policyAt(placed)("assurance.solo_locks"))
        : lockSeconds(kind, false);
      const away = solo ? awayHoldUntil(policyAt(earlyOf(now))(AWAY_KEY)) : null;
      const notice = needsNotice(d, solo) ? soloNotBefore(d.active_ms, seconds, noticeAtForHash(d.hash)) : null;
      const conditions: RemovalProjection["conditions"][number][] = [];
      if (timing.noticeHeld || (notice !== null && notice > d.active_ms + seconds * S)) conditions.push("Witness hold");
      if (away !== null && away > d.active_ms + seconds * S) conditions.push("Away mode");
      if (seconds > baseline) conditions.push("Release floor");
      const { state } = timing;
      if ((state.state === "locked" || state.state === "applied") && state.extended) conditions.push("Interference");
      return Object.freeze({
        computed_ms: lm,
        effective_ms:
          !timing.noticeHeld && (state.state === "locked" || state.state === "applied") ? state.effective_at : null,
        conditions: Object.freeze(conditions),
      });
    };
    return {
      removal_review: Object.freeze({
        solo: project(true),
        current: project(need.solo),
        approvals: Object.freeze(
          Object.fromEntries(
            decisions
              .filter((d) => d.kind === kind && d.active_ms === null && waiting(d, now))
              .map((d) => [d.body_sha256, project(need.solo, d)]),
          ),
        ),
      }),
    };
  };
  const baseRule = baselineRule(effective.view?.floors.caps.baseline);
  const soloLong = soloLocksLengthened(policyAt(now.late)("assurance.solo_locks"));
  const changeWaits = (): Pick<FoldState, "change_waits"> => {
    if (installNow === null || degraded !== null) return {};
    const [kind, lm, views] = ["policy.change" as const, now.early, keeperViews(roster, frozenAt(now))];
    return changeWaitsView(
      {
        lockFor: (cls, facts, solo) => lockFor({ kind, cls, lm, facts, header: installNow }, solo),
        readPolicy: policyAt(lm),
        views,
        quorums,
        censusDrops,
        decisions,
        unlockedCaps: policyAt(now.late)("assurance.unlocked_caps"),
        baselineRule: baseRule,
        runFacts,
        soloLengthened: soloLong,
        hasWitness: witness !== null,
        awayUntil: policyAt(earlyOf(now))(AWAY_KEY),
      },
      now,
    );
  };

  // Proof: applied orders with what ended and sealed each, applied publications with what withdrew each.
  const proofRecords = (): ProofRecords => projectProofRecords(decisions, installNow !== null && degraded === null);
  const readbackRecorded =
    carriedNow !== null &&
    installNow !== null &&
    typeof input.commitments.a17_readback === "string" &&
    input.commitments.a17_readback === a17ReadbackRecord(installNow.genesis_hash);
  const genesisReadBack = genesisWitnessNow !== "waiting" || readbackRecorded;
  const genesisDefend =
    carriedNow?.defend == null
      ? null
      : Object.freeze({
          classes: carriedNow.defend.classes,
          effective: genesisReadBack && genesisDefendLicensed,
        });

  // Defend on and off, one reading for every reader (kinds/defend.ts). Applied class-defend records in the order they
  // took effect; a revoked or failed one is not applied. Nothing in a degraded fold or before genesis.
  const defendNow = ((): DefendStatus => {
    if (genesisDefend === null && !decisions.some((d) => d.kind.startsWith("defend."))) return DEFEND_OFF;
    if (installNow === null || degraded !== null) return DEFEND_OFF;
    const applied: DefendApplied[] = [];
    const inEffect = decisions
      .filter((d) => d.status === "applied" && d.cls === "defend")
      .sort((a, b) => (a.effective_at ?? a.lm) - (b.effective_at ?? b.lm) || a.idx - b.idx);
    for (const d of inEffect) {
      const at_ms = d.effective_at ?? d.lm;
      if (d.kind === "defend.enable" && d.payload.kind === "defend_enable") {
        applied.push({ kind: "defend.enable", body_sha256: d.body_sha256, at_ms, defend: d.payload.defend });
      } else if (d.kind === "defend.disable") {
        applied.push({ kind: "defend.disable", body_sha256: d.body_sha256, at_ms });
      } else if (d.kind === "defend.settings" && d.payload.kind === "defend_settings") {
        applied.push({ kind: "defend.settings", body_sha256: d.body_sha256, at_ms, change: d.payload.change });
      }
    }
    const waiting = decisionViews
      .filter(
        (v) => v.kind === "defend.enable" && v.cls === "defend" && (v.status === "pending" || v.status === "locked"),
      )
      .flatMap((v) => {
        // The waiting enable's own Defend fields, so its notice can list every one of them.
        const d = decisions.find((x) => x.body_sha256 === v.body_sha256 && x.payload.kind === "defend_enable");
        if (d === undefined || d.payload.kind !== "defend_enable") return [];
        return [{ body_sha256: v.body_sha256, seq: v.seq, apply_at_ms: v.apply_at ?? null, defend: d.payload.defend }];
      });
    const carriedDefend = carriedNow?.defend ?? null;
    return defendStatus({
      carried:
        carriedDefend === null || genesisDefend === null
          ? null
          : {
              defend: carriedDefend,
              effective: genesisReadBack,
              licensed: genesisDefendLicensed,
              genesis_lm: installNow.genesis_lm ?? null,
            },
      applied,
      waiting,
      watch: { accounts: policyAt(now.early)("scope.accounts"), clusters: policyAt(now.early)("scope.clusters") },
    });
  })();
  // The keeper is away: every solo lock is held until 12 hours after they are back (sologuards.ts).
  if (awayNow(policyAt(earlyOf(now))(AWAY_KEY), now)) alarm("AUTHORITY_AWAY");
  // A burst of unlocked signatures by one keeper pages for a day (caps.ts): counted authority records and
  // stand-downs here; the Defend verifier counts standard acts with the same rule.
  const unlocked: (UnlockedSignature & { readonly seq: number | null })[] = [];
  for (const d of decisions) {
    if (d.counted !== undefined)
      unlocked.push({ keeper: d.author, at_ms: d.counted.at_ms, kind: d.counted.kind, seq: d.seq });
  }
  for (const sd of standdowns) {
    if (sd.cls === "standdown") unlocked.push({ keeper: sd.author, at_ms: sd.lm, kind: "standdown", seq: null });
  }
  for (const b of signingBursts(unlocked)) {
    if (b.at_ms + DAY_MS <= now.early) continue;
    const seq = unlocked[b.index]?.seq ?? null;
    alarm("KEEPER_SIGNING_BURST", seq === null ? {} : { seq });
  }

  // The exceptions in force and their extensions, from the decisions as they stand. A revoke, a keeper's removal or an
  // end ended them already (`endDecision`); a degraded fold applies none.
  const exceptionViews = (): {
    readonly exceptions: readonly ExceptionView[];
    readonly pass_extensions: readonly PassExtensionView[];
  } => {
    if (degraded !== null) return { exceptions: Object.freeze([]), pass_extensions: Object.freeze([]) };
    const at = now.late;
    const extensions: PassExtensionView[] = [];
    for (const d of decisions) {
      if (d.status !== "applied" || d.payload.kind !== "pass_extend" || d.seq === null) continue;
      const t = decisionByBody.get(d.payload.target);
      if (t === undefined || t.status !== "applied" || t.seq === null || !passLive(t, at)) continue;
      if (t.kind !== "accept_class" && t.kind !== "policy.change") continue;
      // One extension per pass and finding, the newest standing for it; one of a finding the basis lists counts nothing.
      const f = d.payload.finding;
      const p = t.payload;
      const basis =
        p.kind === "accept_class" ? p.quiet.quiets : p.kind === "policy" ? (p.change.quiet?.quiets ?? []) : [];
      if (basis.includes(f.id)) continue;
      const view = Object.freeze({ seq: d.seq, target_seq: t.seq, target_kind: t.kind, finding: f });
      const n = extensions.findIndex((x) => x.target_seq === t.seq && x.finding.id === f.id);
      if (n < 0) extensions.push(view);
      else extensions[n] = view;
    }
    const out: ExceptionView[] = [];
    for (const d of decisions) {
      if (d.status !== "applied" || d.seq === null) continue;
      const p = d.payload;
      if (p.kind !== "suppress" && p.kind !== "accept_class") continue;
      const expires_ms = p.kind === "suppress" ? p.suppress.expires_ms : p.accept.expires_ms;
      if (expires_ms <= at) continue;
      const mine = extensions.filter((x) => x.target_seq === d.seq);
      out.push(
        Object.freeze({
          seq: d.seq,
          kind: p.kind,
          body_sha256: d.body_sha256,
          cls: d.cls === "quiet.narrow" ? "quiet.narrow" : "quiet",
          author: d.author,
          signers: Object.freeze(d.signers.map((x) => x.keeper_id)),
          effective_at: d.effective_at ?? null,
          expires_ms,
          ...(p.kind === "suppress"
            ? {
                target: p.suppress.target,
                ...(p.suppress.reason_code === undefined ? {} : { reason_code: p.suppress.reason_code }),
              }
            : { accept: p.accept.class }),
          ceiling: p.quiet.ceiling + mine.length,
          quiets: Object.freeze([...p.quiet.quiets, ...mine.map((x) => x.finding.id)]),
          basis_run_id: p.quiet.run_id,
        }),
      );
    }
    return { exceptions: Object.freeze(out), pass_extensions: Object.freeze(extensions) };
  };

  return Object.freeze({
    status,
    degraded,
    degraded_cause: degraded === null ? null : degradedCause,
    install,
    genesis: genesisFacts,
    witness,
    genesis_witness: genesisWitnessNow,
    genesis_defend: genesisDefend,
    a17_readback: readbackRecorded,
    defend: defendNow,
    defend_orders: Object.freeze(
      installNow === null || degraded !== null
        ? []
        : decisions
            .filter((d) => d.status === "applied" && d.cls === "defend" && d.payload.kind === "defend_order")
            .sort((a, b) => (a.effective_at ?? a.lm) - (b.effective_at ?? b.lm) || a.idx - b.idx)
            .flatMap((d) =>
              d.payload.kind === "defend_order"
                ? [
                    Object.freeze({
                      seq: d.seq,
                      body_sha256: d.body_sha256,
                      author: d.author,
                      effective_at: d.effective_at ?? d.lm,
                      order: d.payload.order,
                      reviews: Object.freeze(
                        decisions
                          .filter((r) => r.status === "applied" && r.payload.kind === "order_review")
                          .flatMap((r) =>
                            r.payload.kind === "order_review" && r.payload.order === d.body_sha256
                              ? [
                                  Object.freeze({
                                    seq: r.seq,
                                    author: r.author,
                                    effective_at: r.effective_at ?? r.lm,
                                    report: r.payload.review.report,
                                  }),
                                ]
                              : [],
                          ),
                      ),
                    }),
                  ]
                : [],
            ),
    ),
    policy_changes: Object.freeze(
      Object.fromEntries(
        [...policyChanges].map(([key, list]) => [
          key,
          Object.freeze(list.filter((x) => x.d.status === "applied").map((x) => x.change)),
        ]),
      ),
    ),
    policy_by: Object.freeze(
      Object.fromEntries(
        [...policyChanges].map(([key, list]) => [
          key,
          Object.freeze(
            list
              .filter((x) => x.d.status === "applied")
              .map((x) => ("body_sha256" in x.d ? (x.d as Decision).body_sha256 : null)),
          ),
        ]),
      ),
    ),
    ...exceptionViews(),
    carried_head: install === null || degraded !== null ? null : headNow,
    defend_paused_by_recovery: recoveredByRegenesis,
    notice_hold: noticeHold,
    recovery_lock_days: recoveryLockDays,
    recovery_commitment: signedRecovery,
    trust: Object.freeze({
      adopted: adoptedNow,
      own: ownHashes,
      current: trustCurrent,
      delta: trustDeltaNow,
      distrust_pending: Object.freeze([...effective.distrust]),
    }),
    ...adoptionReview(),
    ...removalReview(),
    ...changeWaits(),
    epoch,
    epoch_root: placement === null ? null : (placement as Placement).epoch_root,
    head: last,
    chain: acceptedBySeq,
    roster,
    people: Object.freeze([...people.values()]),
    people_records: Object.freeze(
      [...peopleBy.entries()].map(([email_hmac, body_sha256]) => Object.freeze({ email_hmac, body_sha256 })),
    ),
    quorums,
    decisions: Object.freeze(decisionViews),
    signed_at: signedAt,
    refused: Object.freeze(refused),
    freezes: Object.freeze(freezeViews),
    standdowns: Object.freeze(
      standdowns.map((s) =>
        Object.freeze({
          kind: s.kind,
          solo: s.solo,
          withdrawals: Object.freeze([...s.withdrawals]),
          author: s.author,
          lm: s.lm,
          body_sha256: s.body_sha256,
          cosigned: s.cosigned,
          countermanded_at: s.countermanded_at,
          countermandable: countermandable(s),
          ...(s.kind === "defend.order_end" ? { order: s.target } : {}),
        }),
      ),
    ),
    licenses: Object.freeze([...installed]),
    license: lic.status,
    policy: Object.freeze(policy),
    strays: walk.strays,
    tampered: walk.tampered,
    mailbox_seen: mailboxSeen,
    alarms: Object.freeze(alarms),
    solo_pending: soloPending,
    ...baselineView(runFacts, baseRule, now, soloLong),
    witness_records: Object.freeze({
      channels,
      change: witnessChange,
      clusters: Object.freeze([...clusters.values()].filter((c) => c.unenrolled_by === null).map((c) => c.enrolment)),
      drills: Object.freeze([...drills]),
      exceptions: Object.freeze([...exceptions]),
      acknowledged_forks: Object.freeze([...acknowledged]),
    }),
    install_records: installRecords(),
    proof_records: proofRecords(),
    intel_records: Object.freeze({ baseline_accepts: Object.freeze([...baselineAccepts]) }),
    secret_records: Object.freeze({ stages: Object.freeze([...stages]) }),
    case_records: Object.freeze({
      decisions: Object.freeze(
        [...caseDecisions]
          .sort((a, b) => a.effective_at_ms - b.effective_at_ms || (a.seq ?? 0) - (b.seq ?? 0))
          .map(({ body_sha256: _b, ...rest }) => Object.freeze(rest)),
      ),
    }),
  });
}

/** The canonical bytes of a state, for `state_sha256` comparisons between folders. */
export function stateText(state: FoldState): string {
  return canon({
    status: state.status,
    degraded: state.degraded,
    head: state.head,
    quorums: state.quorums,
    decisions: state.decisions,
    refused: state.refused,
    freezes: state.freezes,
    standdowns: state.standdowns,
    policy: state.policy,
  } as unknown as Json);
}

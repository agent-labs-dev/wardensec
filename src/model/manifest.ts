import { z } from "zod";
import type { Lane } from "../authority/kernel/policykeys/model-target.js";
import { EventFamilySummary } from "./event.js";
import { RuleId } from "./finding.js";
import { KnowledgeRecord } from "./knowledge.js";
import {
  AccountId,
  addIssue,
  ClusterName,
  type DecisionId,
  Eid,
  EnrolmentId,
  FingerprintKeyId,
  GitSha,
  ImageDigest,
  InstanceId,
  IsoDateTime,
  NonNegInt,
  Pack,
  PosInt,
  Region,
  RunId,
  Sha256Hex,
  sha256Hex,
  Token,
} from "./primitives.js";
import { RunProfile } from "./profile.js";
import {
  CollectorId,
  CollectorReceipt,
  type ReceiptObservations,
  ReceiptReason,
  StoredCollectorReceipt,
} from "./receipt.js";
import { ulidMonth } from "./ulid.js";

// Run states (stage 0). Baseline = most recent manifest in {COMPLETE, PARTIAL} passing the digest cross-check.
export const RunState = z.enum(["COMPLETE", "PARTIAL", "DEGRADED", "FAILED", "FAILED_POST"]);
export type RunState = z.infer<typeof RunState>;

export const BaselineStatus = z.enum(["OK", "SUSPECT", "UNVERIFIED", "NONE"]);
export type BaselineStatus = z.infer<typeof BaselineStatus>;

// org.mode after DescribeOrganization resolved `auto`.
export const OrgModeResolved = z.enum(["none", "member", "delegated", "management"]);
export type OrgModeResolved = z.infer<typeof OrgModeResolved>;

export const SCHEMA_VERSION = "1.0";
export const SchemaVersion = z.string().regex(/^[0-9]+\.[0-9]+$/, "expected major.minor");
export const RulepackVersion = z.string().regex(/^v?[0-9]+(\.[0-9]+){0,2}$/, "expected a rulepack version");

// "<account>/<region>" or "<account>/<cluster>" (receiptScopeKey).
export const ScopeKey = z
  .string()
  .regex(/^[0-9]{12}\/([a-z]{2}(-[a-z]+)+-[0-9]|global|[0-9A-Za-z][A-Za-z0-9_-]{0,99})$/, "expected <account>/<scope>");
export type ScopeKey = z.infer<typeof ScopeKey>;

// "<account>/<region>/<cluster>" — the key of `Coverage.cluster_reads`, and the only cluster key in the product that is
// unique in the DENOMINATOR rather than in the register.
export const ClusterScopeKey = z
  .string()
  .regex(
    /^[0-9]{12}\/([a-z]{2}(-[a-z]+)+-[0-9])\/[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/,
    "expected <account>/<region>/<cluster>",
  );
export type ClusterScopeKey = z.infer<typeof ClusterScopeKey>;

// The key above, from a cluster reference. One definition, so the writer and every reader cannot drift.
export function clusterScopeKey(c: { account: string; region: string; name: string }): string {
  return `${c.account}/${c.region}/${c.name}`;
}

// STS RoleSessionName charset; the hub's is assigned by Pod Identity and recorded, not chosen.
export const SessionName = z.string().regex(/^[\w+=,.@-]{2,64}$/, "expected an STS session name");

// A pod name (DNS label).
export const PodName = z.string().regex(/^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/, "expected a pod name");

// A request hostname as the routing handler records it (lowercase DNS name).
export const HostName = z.string().regex(/^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$/, "expected a hostname");

// The run's own egress probe (run/steps/selfcheck.ts): a raw connect to a cross-region STS host that bypasses every
// proxy setting, which the NetworkPolicy must drop.
export const EgressProbe = z.strictObject({
  host: HostName,
  result: z.enum(["connected", "timeout", "refused", "unreachable", "error"]),
  dropped: z.boolean(),
});
export type EgressProbe = z.infer<typeof EgressProbe>;

// How a cluster is observed (from the register in config.kubernetes.clusters).
export const ClusterObservation = z.enum(["resident", "aws", "excluded"]);
export type ClusterObservation = z.infer<typeof ClusterObservation>;

export const ClusterRef = z.strictObject({
  account: AccountId,
  region: Region,
  name: ClusterName,
  // KEPT: every manifest written before the register carries it, and the differ keys nothing on `observation`.
  resident: z.boolean(),
  // The register's mode for this cluster. Optional rather than defaulted: an older manifest would
  // otherwise read `aws` for its own home cluster and claim a run nobody made was never read from inside.
  observation: ClusterObservation.optional(),
  // The AWS-side receipts for this cluster (eks today, eks-audit once it lands) were all OK.
  observed_from_aws: z.boolean().optional(),
  // When the inside read landed, and — when there was none — the one word saying why.
  inside_read_at: IsoDateTime.optional(),
  inside_attempted_at: IsoDateTime.optional(),
  inside_reason: ReceiptReason.optional(),
});
export type ClusterRef = z.infer<typeof ClusterRef>;

// The mode a cluster was observed under, for a manifest of any age.
export function clusterObservation(c: Pick<ClusterRef, "resident" | "observation">): ClusterObservation {
  return c.observation ?? (c.resident ? "resident" : "aws");
}

// What the inside read of one cluster was, this run.
export const ClusterRead = z.strictObject({
  via: z.enum(["in_process", "bundle", "none"]),
  // Everything below belongs to a bundle (depth 2) and is absent for an in-process or absent read.
  seq: z.number().int().optional(),
  bundle_id: RunId.optional(),
  collected_to: IsoDateTime.optional(),
  collector_version: z.strictObject({ image_digest: ImageDigest, git_sha: GitSha }).optional(),
  sig_ok: z.boolean().optional(),
  freshness: z.enum(["fresh", "clock_only", "stale"]).optional(),
  items: z.number().int().optional(),
});
export type ClusterRead = z.infer<typeof ClusterRead>;

export const ControlCounts = z.strictObject({
  pass: NonNegInt,
  fail: NonNegInt,
  na: NonNegInt,
});
export type ControlCounts = z.infer<typeof ControlCounts>;

// The places Warden knows exist and does not read (.5): organisation accounts outside the scope, enabled regions a
// scoped account has that the scan skips, clusters the register excludes.
export const UnwatchedPlaces = z.strictObject({
  accounts: z.array(AccountId),
  regions: z.array(z.strictObject({ account: AccountId, region: Region })),
  clusters: z.array(z.strictObject({ account: AccountId, region: Region, cluster: ClusterName })),
});
export type UnwatchedPlaces = z.infer<typeof UnwatchedPlaces>;

export const OrganizationObservation = z.strictObject({
  role: z.enum(["management", "member", "none", "unobserved"]),
  directory: z.enum(["complete", "limited", "unobserved", "not_applicable"]),
});
export type OrganizationObservation = z.infer<typeof OrganizationObservation>;
export const EventRead = z.strictObject({
  account: AccountId,
  region: Region,
  from: IsoDateTime,
  to: IsoDateTime,
  source: z.enum(["lookup", "cwlogs", "lane", "mixed"]),
  verified: z.array(z.enum(["sign", "object_data", "management"])).max(3),
});
export type EventRead = z.infer<typeof EventRead>;
export const Coverage = z.strictObject({
  event_reads: z.array(EventRead).optional(),
  accounts: z.array(AccountId),
  regions_by_account: z.record(AccountId, z.array(Region)),
  clusters: z.array(ClusterRef),
  receipts: z.array(CollectorReceipt),
  controls: ControlCounts,
  org_mode: OrgModeResolved,
  organization: OrganizationObservation.optional(),
  // Every collector the plan named, whether or not it is in this build: the coverage line's denominator. A planned
  // collector without a receipt is never counted OK.
  planned_collectors: z.array(CollectorId).default([]),
  // How each discovered cluster was read from inside this run, keyed by `clusterScopeKey` —
  // "<account>/<region>/<cluster>", never the bare name and never account+name: two accounts may hold clusters of the
  // same name (common in practice) and one account may hold two regions' clusters of the same name, and either collapse
  // would drop one of them from the count, which is the one thing this record exists to make impossible.
  cluster_reads: z.record(ClusterScopeKey, ClusterRead).default({}),
  // How each event family read across the run's planned event scopes: one row per family the run asked for, so
  // technique coverage is computed from sealed data. Absent on a manifest written before it (read as none).
  families: z
    .array(EventFamilySummary)
    .max(64)
    .optional()
    .check((ctx) => {
      const seen = new Set<string>();
      (ctx.value ?? []).forEach((f, i) => {
        if (seen.has(f.family)) addIssue(ctx, [i, "family"], `family ${f.family} listed twice`);
        seen.add(f.family);
      });
    }),
  // Absent on a manifest written before: the next run then states its places and raises nothing.
  unwatched: UnwatchedPlaces.optional(),
});
export type Coverage = z.infer<typeof Coverage>;
const StoredCoverage = Coverage.extend({ receipts: z.array(StoredCollectorReceipt) });

export const EvidenceIndexEntry = z.strictObject({
  ahash: Sha256Hex,
  vhash: Sha256Hex,
});
export type EvidenceIndexEntry = z.infer<typeof EvidenceIndexEntry>;

export const EventWindow = z
  .strictObject({
    from: IsoDateTime,
    to: IsoDateTime,
    reached_from_by_scope: z.record(ScopeKey, IsoDateTime),
  })
  .check((ctx) => {
    if (ctx.value.to < ctx.value.from) addIssue(ctx, ["to"], "window end precedes its start");
  });
export type EventWindow = z.infer<typeof EventWindow>;

// S3 object key under the state prefix (layout).
export const StateKey = z.string().regex(/^wardensec\/[a-z0-9-]{1,32}\/[A-Za-z0-9_./-]+$/, "expected a state key");

// The first run chains from a zero hash. Trusted state (H13).
export const TrustedKey = z.enum([
  "aggregates",
  "long_memory",
  "excluded_index",
  "graph",
  "paths",
  "resolved_index",
  "jewel_set",
  // vulns/knowledge.json, the advisory chain, delegation, floor and guard the next full run checks the feed against.
  "vuln_knowledge",
]);
export type TrustedKey = z.infer<typeof TrustedKey>;

// An S3 object version id as S3 assigns it: opaque, at most 1,024 characters from this set.
export const S3VersionId = z.string().regex(/^[A-Za-z0-9._+/=@~-]{1,1024}$/, "expected an S3 version id");
export type S3VersionId = z.infer<typeof S3VersionId>;

export const TrustedBinding = z.strictObject({ key: StateKey, version_id: S3VersionId, sha256: Sha256Hex });
export type TrustedBinding = z.infer<typeof TrustedBinding>;

export const TrustedState = z.partialRecord(TrustedKey, TrustedBinding);
export type TrustedState = z.infer<typeof TrustedState>;

export const GENESIS_CHAIN_HASH = "0".repeat(64);

// chain_hash = sha256(prev_chain_hash || report_hash || run_id), "||" = string concatenation.
export function chainHash(prevChainHash: Sha256Hex, reportHash: Sha256Hex, runId: RunId): Sha256Hex {
  return sha256Hex(`${prevChainHash}${reportHash}${runId}`);
}

// The acceptance record, written before the post. A manifest is the baseline for the next run.
export const RuleStatus = z.enum(["shadow", "live"]);
export const RuleStatusRecord = z.strictObject({
  status: RuleStatus,
  since: IsoDateTime,
  // introduced: new to this install; seen: ran here before, or in the rule pack it ran under; bootstrap: its first run;
  // policy: rules.status pins it; promoted / demoted: the ledger moved it today or on an earlier run.
  because: z.enum(["introduced", "seen", "bootstrap", "policy", "promoted", "demoted"]),
  // The instant the ledger started counting marks against this rule: the day it went live here (or entered shadow),
  // renewed by a promotion or a policy pin, kept through a demotion.
  measured_from: IsoDateTime.optional(),
  fired: NonNegInt,
  reviewed: NonNegInt,
  marked_false: NonNegInt,
  precision: z.number().min(0).max(1).nullable(),
});
export type RuleStatusRecord = z.infer<typeof RuleStatusRecord>;

// The most runs one manifest sets aside (see `set_aside` below).
export const SET_ASIDE_MAX = 64;

// The longest random delay a scheduled full run waits before it starts, in seconds.
export const START_DELAY_MAX_S = 30 * 60;

export const EventSourceKind = z.enum(["lookup", "stream", "mixed", "lane"]);

export type EventSourceKind = z.infer<typeof EventSourceKind>;

export const SnapshotManifest = z
  .strictObject({
    run_id: RunId,
    instance_id: InstanceId,
    // Defaulted so a manifest written before profiles parses as the full run it was.
    profile: RunProfile.default("full"),
    started: IsoDateTime,
    finished: IsoDateTime,
    state: RunState,
    schema_version: SchemaVersion,
    rulepack_version: RulepackVersion,
    packs: z.array(Pack).min(1),
    image_digest: ImageDigest,
    git_sha: GitSha,
    policy_git_sha: GitSha,
    config_hash: Sha256Hex,
    suppressions_hash: Sha256Hex,
    allowlists_hash: Sha256Hex,
    fingerprint_key_id: FingerprintKeyId,
    hub_session_name: SessionName,
    sts_region: Region,
    // The Job pod this run executed in: the successor's digest cross-check reads that pod's imageID.
    pod_name: PodName.optional(),
    // Seconds this run waited after its tick gate before starting, drawn from the crypto RNG: a scheduled full run's
    // start cannot be read off the CronJob schedule. Absent on a run that did not wait (manual, break-glass, the log
    // profile) and on a manifest written before the delay.
    start_delay_s: z.number().int().min(0).max(START_DELAY_MAX_S).optional(),
    coverage: StoredCoverage,
    standing: z
      .strictObject({
        scope: Sha256Hex,
        management: AccountId.nullable(),
        jewels: z.array(AccountId),
        consumers: z.array(z.strictObject({ pin: Sha256Hex, used: z.boolean() })),
        trails: z.array(z.strictObject({ arn: z.string(), group: z.string() })),
        rules: z.array(z.string()),
        roles: z.array(z.string()),
      })
      .optional(),
    // Subscription ARN hashes from the last complete Pager listing in this scan profile.
    pager_subscriptions_lost: z.number().int().min(1).max(1000).optional(),
    pager_subscriptions: z.array(Sha256Hex).max(1000).optional(),
    // Hosts this run reached through the egress proxy, the handler's attempt count each (src/net/http.ts): the
    // scanner's side of the per-host CONNECT reconciliation (alarm ii).
    proxied_hosts: z.record(HostName, PosInt).default({}),
    // The first 8 hex of sha256 over each secret value the run's sink booted with: what the Config page shows beside
    // the fingerprint an admin staged. Absent on a manifest written before the sink moved in-process.
    secrets_fingerprints: z
      .strictObject({
        model_key: z
          .string()
          .regex(/^[0-9a-f]{8}$/)
          .nullable(),
      })
      .optional(),
    // Absent on a manifest written before the scan probed its own egress.
    egress_probe: EgressProbe.optional(),
    evidence_index: z.record(Eid, EvidenceIndexEntry),
    event_window: EventWindow,
    // The end of the install's first read, carried run to run: earlier events are history, not a watched stop.
    watching_since: IsoDateTime.optional(),
    // The serving sources. A failed probe followed by LookupEvents remains a lookup read.
    // Absent on a manifest written before the field, which read LookupEvents.
    event_source: EventSourceKind.optional(),
    // The trail stream's measured delivery lag this run, the read window's p99 in seconds (the delivery bound comes
    // from a week of these); null when the stream answered nothing to measure. Absent when the stream was not read.
    stream_lag_s: z.number().min(0).nullable().optional(),
    event_count: NonNegInt,
    event_ids_sha256: Sha256Hex,
    aggregates_ref: StateKey,
    // each trusted object this run wrote, or carried forward from the run it trusted when its own write did not land,
    // by version and hash. Absent on a manifest written before the binding: the next run reads those objects unbound
    // once and binds what it writes.
    trusted_state: TrustedState.optional(),
    // what the run matched software against (model/knowledge.ts): the advisory knowledge watermark, or why there was
    // none. Absent on a manifest written before the field, on an hourly run, and where no advisory source is wired.
    knowledge: KnowledgeRecord.optional(),
    baseline_run_id: RunId.nullable(),
    baseline_status: BaselineStatus,
    // Every rule id this install has ever evaluated, this run's included (BASELINE row, per rule version).
    rules_seen: z.array(RuleId).max(512).optional(),
    // Shadow mode and the precision ledger (policy/shadow.ts): per rule, whether it posts or only counts, since when
    // and why, what it fired this run and how its reviewed rows stood over the last 30 days.
    rules_status: z.record(RuleId, RuleStatusRecord).optional(),
    // Successor re-posts this run's NEW set once (NEW >= 3x the 30-day median, or a NEW CRITICAL) [H11].
    repost_next: z.boolean(),
    // The console's credential ledger as this run read it: the anchor the next run pins its walk to, so a rewritten
    // prefix or a rolled-back head reads as broken, and the bodies it refused. Optional, so an older manifest parses.
    enrolments_head: EnrolmentId.nullable().optional(),
    enrolments_head_hash: Sha256Hex.nullable().optional(),
    enrolments_count: NonNegInt.optional(),
    enrolments_refused: z
      .array(z.strictObject({ id: EnrolmentId, why: Token, body_hash: Sha256Hex }))
      .max(2000)
      .optional(),
    // Runs this one set aside: each wrote its manifest and then stopped before the ledger recorded it (a pod killed
    // between b and e, or a ledger write that failed).
    set_aside: z.array(RunId).max(SET_ASIDE_MAX).optional(),
    prev_chain_hash: Sha256Hex,
    report_hash: Sha256Hex,
    chain_hash: Sha256Hex,
  })
  .check((ctx) => {
    const m = ctx.value;
    if (m.finished < m.started) addIssue(ctx, ["finished"], "finished precedes started");
    if (!m.packs.includes("core")) addIssue(ctx, ["packs"], "core is always enabled");
    for (const id of m.set_aside ?? []) {
      if (id >= m.run_id) addIssue(ctx, ["set_aside"], "a run can only set aside a run that started before it");
    }
    if (new Set(m.set_aside ?? []).size !== (m.set_aside ?? []).length) {
      addIssue(ctx, ["set_aside"], "a run is set aside once");
    }
    if ((m.baseline_run_id === null) !== (m.baseline_status === "NONE")) {
      addIssue(ctx, ["baseline_status"], "baseline_status NONE exactly when baseline_run_id is null");
    }
    if (m.chain_hash !== chainHash(m.prev_chain_hash, m.report_hash, m.run_id)) {
      addIssue(ctx, ["chain_hash"], "chain_hash must equal sha256(prev_chain_hash || report_hash || run_id)");
    }
  });
type StoredSnapshotManifest = z.infer<typeof SnapshotManifest>;
export type SnapshotManifest = Omit<StoredSnapshotManifest, "coverage"> & {
  coverage: Coverage;
  observations_unread?: Token;
};

export function manifestWithReadObservations(
  manifest: StoredSnapshotManifest,
  observations: z.infer<typeof ReceiptObservations> | null = null,
): SnapshotManifest {
  if (observations === null) return manifest;
  const byIndex = new Map(observations.map((entry) => [entry.index, entry.observations]));
  const coverage = manifest.coverage;
  return {
    ...manifest,
    coverage: {
      ...coverage,
      receipts: coverage.receipts.map((receipt, index) => {
        const read_observations = byIndex.get(index);
        return read_observations === undefined ? receipt : { ...receipt, read_observations };
      }),
    },
  };
}

// s3://<STATE_BUCKET>/wardensec/<install id>/... (S3 layout; on AWS the instance id is the hub's InstallId).
export type StateScope = InstanceId | { instance_id: InstanceId; profile: RunProfile };

export function statePrefix(scope: StateScope): string {
  if (typeof scope === "string") return `wardensec/${scope}`;
  return scope.profile === "full"
    ? `wardensec/${scope.instance_id}`
    : `wardensec/${scope.instance_id}/profiles/${scope.profile}`;
}

// The instance a scope belongs to, and the profile it names (`full` for a bare instance).
export function scopeInstance(scope: StateScope): InstanceId {
  return typeof scope === "string" ? scope : scope.instance_id;
}

export function scopeProfile(scope: StateScope): RunProfile {
  return typeof scope === "string" ? "full" : scope.profile;
}

// Every object a run keeps under runs/, as <run_id>.<suffix>. The one table: the writers below and the runs reader
// (state/s3.ts) both take their names from it, so a new object cannot land where the reader does not know it.
export const RUN_OBJECT_SUFFIX = {
  manifest: "manifest.json",
  post: "post.json",
  delivery: "delivery.json",
  started: "started.json",
  failed: "failed.json",
  objects: "objects.json",
  telemetry: "telemetry.json.gz",
  checkpoint: "checkpoint.json",
  revocations: "revocations.json.gz",
  history: "history.json.gz",
  excluded: "excluded.json",
  rules: "rules.json",
  cases: "cases.json",
  advisoryCases: "advisory-cases.json",
  contain: "contain.json",
  died: "died.json",
  unrecorded: "unrecorded.json",
  vulns: "vulns.json",
  inventory: "inventory.json",
} as const;
export type RunObjectKind = keyof typeof RUN_OBJECT_SUFFIX;

function runObjectKey(scope: StateScope, runId: RunId, kind: RunObjectKind): string {
  return `${statePrefix(scope)}/runs/${runId}.${RUN_OBJECT_SUFFIX[kind]}`;
}

export const stateKeys = {
  runs: (scope: StateScope) => `${statePrefix(scope)}/runs/`,
  manifest: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "manifest"),
  post: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "post"),
  // runs/<run_id>.delivery.json: additive per-run Slack and signed webhook delivery receipt.
  runDelivery: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "delivery"),
  // runs/<run_id>.started.json: written by the tick gate the moment it commits to a run, so the console can tell a tick
  // from a run (every tick is a Job of CronJob wardensec, so a bare activeJobs() read would flicker "running" every
  // couple of minutes) and can say the one thing it could not say before: the run stopped without finishing.
  runStart: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "started"),
  runFailure: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "failed"),
  // runs/<run_id>.objects.json: the run's objects list. One entry per write-once object the run wrote, the manifest
  // included, and the run's board input when a refused report was its one fault (state/refused-report.ts).
  objects: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "objects"),
  // runs/<run_id>.telemetry.json.gz: the run's telemetry record (.1), written once by persist step `telemetry` before
  // the manifest, so the objects list and the record's seal cover it.
  telemetry: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "telemetry"),
  // runs/<run_id>.checkpoint.json: the rules-only checkpoint, written once at the freeze seal, before the model step,
  // so Defend can bind an act to a finding while the model is still running.
  checkpoint: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "checkpoint"),
  // runs/<run_id>.excluded.json: what the run's learn step kept from the behaviour baseline, written once after the
  // seal and listed in the run's objects list.
  excluded: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "excluded"),
  // Scoped history is written once and pinned by the run's sealed objects list.
  revocations: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "revocations"),
  scopedHistory: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "history"),
  // runs/<run_id>.rules.json: the per-run rule summary, written once by persist and listed in the run's objects list.
  ruleSummary: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "rules"),
  // rules/upgrades/<fields_sha256>.json: the first run under a field table's upgrade of the written rules
  // (rules/custom/upgrade.ts upgradeOnRelease), written once per table under the instance prefix, so every profile
  // shares one and a later table reads the lines an older one had.
  rulesUpgrade: (scope: StateScope, fieldsSha256: string) =>
    `${statePrefix(scopeInstance(scope))}/rules/upgrades/${fieldsSha256}.json`,
  // runs/<run_id>.cases.json: the run's case index: each case's id, the ids it absorbed, when it
  // opened and its seed fingerprints, written once by persist_post and listed in the run's objects list, so the next
  // run's cases step reads it as `prior` and a case keeps its id across runs.
  runCases: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "cases"),
  runAdvisoryCases: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "advisoryCases"),
  // runs/<run_id>.contain.json: the Contain panel's facts beside the board (src/model/run-contain.ts): each offering
  // finding's targets and cited trail event ids, written once by persist_post and listed in the objects list.
  runContain: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "contain"),
  // cases/current.json: which run's case index is the newest. Rewritten by every run that writes one; never trusted as
  // evidence: a lost or rewritten pointer only re-mints case ids, it never hides a case.
  casesCurrent: (scope: StateScope) => `${statePrefix(scope)}/cases/current.json`,
  // live/snapshot.json: the console's live snapshot (src/console/model/cases.ts LiveSnapshot), written by the full
  // run's persist_post from code and rewritten at the end of its agents step.
  liveSnapshot: (scope: StateScope) => `${statePrefix(scope)}/live/snapshot.json`,
  // blast/sweep.json: the daily uniform simulator sweep's cache (src/run/blast-step.ts): its answers and when it last
  // ran. Overwritable and never evidence: a lost cache only means the next sweep runs and cases read `not_in_sweep_yet`
  // until it has.
  blastSweep: (scope: StateScope) => `${statePrefix(scope)}/blast/sweep.json`,
  // obs/counters/<profile>/<run_id>.json: the profile's cumulative counters (.2), written once by persist step
  // `counters` before the manifest.
  died: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "died"),
  // runs/<run_id>.unrecorded.json: a run whose record could not be written; never in its objects list.
  unrecorded: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "unrecorded"),
  diedFound: (scope: StateScope, foundId: string, runId: RunId) =>
    `${statePrefix(scopeInstance(scope))}/obs/died/${foundId}-${runId}.json`,
  countersDir: (scope: StateScope) => `${statePrefix(scopeInstance(scope))}/obs/counters/${scopeProfile(scope)}/`,
  counters: (scope: StateScope, runId: RunId) =>
    `${statePrefix(scopeInstance(scope))}/obs/counters/${scopeProfile(scope)}/${runId}.json`,
  // runs-requested/<request-ulid>.json: the gate's verdict on one signed run request, written with If-None-Match, so it
  // is at once the replay guard, the double-start guard and the object the console reads for status.
  runsRequested: (scope: StateScope) => `${statePrefix(scope)}/runs-requested/`,
  alertTest: (scope: StateScope, id: string, step: "claim" | "receipt") =>
    `${statePrefix(scopeInstance(scope))}/notify/alert-tests/${id}/${step}.json`,
  runRequested: (scope: StateScope, id: string) => `${statePrefix(scope)}/runs-requested/${id}.json`,
  readObservations: (scope: StateScope, runId: RunId) =>
    `${statePrefix(scope)}/snapshots/${runId}.read-observations.json`,
  // Optional review entries for the full scan, written once only after its ledger record is accepted.
  dashboardProposals: (scope: StateScope, runId: RunId) => `${statePrefix(scope)}/dashboard/proposals/${runId}.json`,
  emberScan: (scope: StateScope, runId: RunId) => `${statePrefix(scope)}/snapshots/${runId}.embers.json`,
  snapshot: (scope: StateScope, runId: RunId) => `${statePrefix(scope)}/snapshots/${runId}.json.gz`,
  findings: (scope: StateScope, runId: RunId) => `${statePrefix(scope)}/findings/${runId}.json.gz`,
  evidence: (scope: StateScope, runId: RunId, eid: Eid) => `${statePrefix(scope)}/evidence/${runId}/${eid}.json`,
  aggregates: (scope: StateScope) => `${statePrefix(scope)}/aggregates/current.json`,
  // aggregates/excluded.json: the union of the day's exclusion files, bound in trusted_state as `excluded_index`.
  excludedIndex: (scope: StateScope) => `${statePrefix(scope)}/aggregates/excluded.json`,
  // resolved/index.json: the REOPENED history (model/resolved.ts), rolled every run.
  resolvedIndex: (scope: StateScope) => `${statePrefix(scope)}/resolved/index.json`,
  llmCache: (scope: StateScope, key: Sha256Hex) => `${statePrefix(scope)}/llm-cache/${key}.json`,
  ledgerHead: (scope: StateScope) => `${statePrefix(scope)}/ledger/head.json`,
  // notify/case-notices.json: the case notices already delivered, rewritten after each run's mail. Never trusted as
  // evidence: a lost or rewritten ledger only repeats or re-sends a notice.
  caseNotices: (scope: StateScope) => `${statePrefix(scope)}/notify/case-notices.json`,
  caseNoticeIntents: (scope: StateScope) => `${statePrefix(scope)}/notify/case-intents/`,
  caseNoticeIntent: (scope: StateScope, runId: RunId) => `${statePrefix(scope)}/notify/case-intents/${runId}.json`,
  advisoryNoticeOutbox: (scope: StateScope) => `${statePrefix(scopeInstance(scope))}/notify/advisory-outbox.json`,
  caseNoticeOutbox: (scope: StateScope) => `${statePrefix(scopeInstance(scope))}/notify/case-outbox.json`,
  // notify/delivery.json: the push step's delivery book (src/notify/delivery.ts): each target's history, the deliveries
  // a later run retries for 24 hours, what was withheld, the daily letter's last send and its day's tally.
  delivery: (scope: StateScope) => `${statePrefix(scopeInstance(scope))}/notify/delivery.json`,
  // posture/assurance.json: the assurance panel's facts, rewritten by the persist step after the fold
  // (src/posture/store.ts).
  posture: (scope: StateScope) => `${statePrefix(scopeInstance(scope))}/posture/assurance.json`,
  // posture/live.json: what the newest full run read of the account for the panel's live rows (LivePosture), which
  // every run's posture write folds in while it is fresh. One per instance; never evidence.
  postureLive: (scope: StateScope) => `${statePrefix(scopeInstance(scope))}/posture/live.json`,
  // notify/courier-key.json: the public half of the courier key the push step derives from the staged
  // webhook_signing_key, as SPKI PEM with its key id, so a webhook receiver pins the key that signs
  //.
  courierKey: (scope: StateScope) => `${statePrefix(scopeInstance(scope))}/notify/courier-key.json`,
  // notify/readback/<genesis hash>.json: the marker that the genesis readback mail was delivered, written put-if-absent
  // once it was, so the push step sends it once per genesis and every run before that is its retry.
  readbackSent: (scope: StateScope, genesisHash: string) =>
    `${statePrefix(scopeInstance(scope))}/notify/readback/${genesisHash}.json`,
  // authority-lkg/current.json: the scanner's own last known good authority fold (src/authority/lkg.ts). Only the
  // scanner writes it, and no other folder reads it: each folder trusts only its own.
  authorityLkg: (scope: StateScope) => `${statePrefix(scope)}/authority-lkg/current.json`,
  // vulns/knowledge.json: what the last full run's advisory knowledge stood on (src/run/vuln-chain.ts): the feed chain,
  // the newest delegation and the watermark floor, and the changes the diff guard holds. Only the scanner writes it.
  knowledgeState: (scope: StateScope) => `${statePrefix(scope)}/vulns/knowledge.json`,
  // runs/<run>.vulns.json: the run's vulnerability view (vulns/view.ts), written once beside the manifest and listed
  // with it. The Vulnerabilities pages and the Health block read it back; a missing object is not read, never zero.
  vulnsView: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "vulns"),
  // runs/<run>.inventory.json: the running software the run matched (vuln-chain.ts inventoryOf), written once beside
  // the manifest and listed with it.
  vulnsInventory: (scope: StateScope, runId: RunId) => runObjectKey(scope, runId, "inventory"),
  // vulns/open.json: the matches still open after the last full run and the ones it closed, with the evidence that
  // closed each (vulns/open.ts).
  vulnsOpen: (scope: StateScope) => `${statePrefix(scope)}/vulns/open.json`,
  // vulns/first/<run>/: what the 5-minute checks matched a full run's stored inventory on (run/first-match.ts), rewritten
  // for each newer list. For a run that could match nothing itself, a view named by its list goes first; the knowledge
  // names that list, so it only ever points at its own view. The knowledge's sequence is a floor for the next full run.
  firstMatchView: (scope: StateScope, runId: RunId, list: Sha256Hex) =>
    `${statePrefix(scope)}/vulns/first/${runId}/view-${list}.json`,
  firstMatchKnowledge: (scope: StateScope, runId: RunId) => `${statePrefix(scope)}/vulns/first/${runId}/knowledge.json`,
  // The cadence's last answered tick and sweep-overrun streak (run/tick.ts): one small object, rewritten each tick.
  cadence: (scope: StateScope) => `${statePrefix(scope)}/cadence/state.json`,
  // The board: rewritten every run, one page per run, and the run summaries the trend reads.
  dashboardIndex: (scope: StateScope) => `${statePrefix(scope)}/dashboard/index.html`,
  dashboardRun: (scope: StateScope, runId: RunId) => `${statePrefix(scope)}/dashboard/runs/${runId}.html`,
  dashboardHistory: (scope: StateScope) => `${statePrefix(scope)}/dashboard/history.json`,
  // The board's input: what the console renders from, written before the pages.
  dashboardCurrent: (scope: StateScope) => `${statePrefix(scope)}/dashboard/current.json`,
  dashboardRunInput: (scope: StateScope, runId: RunId) => `${statePrefix(scope)}/dashboard/runs/${runId}.json`,
  // Measured reads for the exact board published for this run, written conditionally after the ledger accepts it.
  dashboardExtras: (scope: StateScope, digest: Sha256Hex) => `${statePrefix(scope)}/dashboard/extras-v1/${digest}.json`,
  dashboardAccountReads: (scope: StateScope, runId: RunId) =>
    `${statePrefix(scope)}/dashboard/account-reads/${runId}.json`,
  dashboardReadManagement: (scope: StateScope, runId: RunId) =>
    `${statePrefix(scope)}/dashboard/account-reads/${runId}.management.json`,
  // The console's ledger: the one prefix the console role may write.
  consoleHead: (scope: StateScope) => `${statePrefix(scope)}/console/head.json`,
  // console/runs/<ULID>.json: one signed request that a run start now.
  consoleRuns: (scope: StateScope) => `${statePrefix(scope)}/console/runs/`,
  consoleRun: (scope: StateScope, id: string) => `${statePrefix(scope)}/console/runs/${id}.json`,
  // console/runs/preview-<ULID>.json: one request for a customer-rule preview.
  consolePreviewRun: (scope: StateScope, id: string) => `${statePrefix(scope)}/console/runs/preview-${id}.json`,
  // console/runs/measure-<ULID>.json: one request to measure what a quieting allowlist change would quiet.
  consoleMeasureRun: (scope: StateScope, id: string) => `${statePrefix(scope)}/console/runs/measure-${id}.json`,
  // previews/<sha256 of the conditions>.json: what the wardensec-preview worker wrote for one set of conditions, once.
  previews: (scope: StateScope) => `${statePrefix(scope)}/previews/`,
  preview: (scope: StateScope, key: string) => `${statePrefix(scope)}/previews/${key}.json`,
  consoleDecision: (scope: StateScope, id: DecisionId) => `${statePrefix(scope)}/console/decisions/${id}.json`,
  // The console's credential ledger: which passkeys each operator holds, under the same console/
  // prefix the console role may already write, so no new IAM surface is opened for it.
  consoleOperatorsHead: (scope: StateScope) => `${statePrefix(scope)}/console/operators/head.json`,
  consoleEnrolment: (scope: StateScope, id: EnrolmentId) => `${statePrefix(scope)}/console/operators/${id}.json`,
  // The intent key every console replica signs its forms with.
  consoleIntentKey: (scope: StateScope) => `${statePrefix(scope)}/console/intent-key.json`,
  // setup/a17-path.json: who could change Defend's verifier or signer when A17 enabled Defend, written by A17 in the
  // operator's own session and read by every run to raise DEFEND_PATH_CHANGED. The scanner never writes it.
  a17Path: (scope: StateScope) => `${statePrefix(scopeInstance(scope))}/setup/a17-path.json`,
  // agent/memory/<yyyy-mm>/<run_id>.json: what the run's agents leave the next 30 days of runs, written once and listed
  // in the run's objects list, so the record's seal binds the bytes a reader trusts.
  agentMemory: (scope: StateScope, runId: RunId) =>
    `${statePrefix(scope)}/agent/memory/${ulidMonth(runId)}/${runId}.json`,
  // agent/runs/<yyyy-mm>/<run_id>.json: what a run's agents step did (src/model/agents-result.ts), written once after
  // the run's record; the next run chains it.
  agentRun: (scope: StateScope, runId: RunId) => `${statePrefix(scope)}/agent/runs/${ulidMonth(runId)}/${runId}.json`,
  agentAddendum: (scope: StateScope, runId: RunId) =>
    `${statePrefix(scope)}/agent/addendum/${ulidMonth(runId)}/${runId}.json`,
  agentFlight: (scope: StateScope, slot: number) => `${statePrefix(scope)}/agent/flight/${slot}.json`,
  agentLaneProbe: (scope: StateScope, lane: Lane, revision: string) =>
    `${statePrefix(scope)}/model-runtime/lanes/${lane}/revisions/${revision}.json`,
  agentLaneAllowance: (scope: StateScope, lane: Lane, day: string) =>
    `${statePrefix(scope)}/model-runtime/lanes/${lane}/days/${day}.json`,
  agentInvocation: (scope: StateScope, runId: string, invocationId: string, phase: "attempted" | "outcome") =>
    `${statePrefix(scope)}/agent/invocations/${runId}/${invocationId}/${phase}.json`,

  // agent/started/<yyyy-mm>/<run_id>.json: written once before the step's first model call, so a run that started its
  // model and left no record (it threw, its write failed, it was killed) is chained as the worst case.
  agentStarted: (scope: StateScope, runId: RunId) =>
    `${statePrefix(scope)}/agent/started/${ulidMonth(runId)}/${runId}.json`,
} as const;

// Which keys are written once and which stay overwritable. The bucket policy refuses a put without If-None-Match under
// every write-once prefix (RunObjectsWriteOnce), and the store refuses one before it is sent.
export const WRITE_ONCE_PREFIXES = [
  "runs/",
  "snapshots/",
  "findings/",
  "evidence/",
  "witness/",
  "inbox/",
  "obs/",
  // the agents' memory, one object per run.
  "agent/",
  "notify/case-intents/",
] as const;
export const OVERWRITABLE_KEYS = [
  "model-runtime/lanes/*",
  "aggregates/current.json",
  "aggregates/excluded.json",
  "resolved/index.json",
  "dashboard/*",
  "ledger/head.json",
  "authority-lkg/current.json",
  "vulns/knowledge.json",
  "vulns/open.json",
  // what the 5-minute checks matched a full run's stored inventory on.
  "vulns/first/*",
  "notify/case-notices.json",
  "notify/case-outbox.json",
  "notify/delivery.json",
  // the newest case index pointer and the console's live snapshot.
  "cases/current.json",
  "live/snapshot.json",
  // the blast-radius sweep's cache.
  "blast/sweep.json",
  "posture/assurance.json",
  "posture/live.json",
  // the courier key's public half, rewritten each run that holds a staged signing key.
  "notify/courier-key.json",
  // the genesis readback's sent marker, one per genesis, written put-if-absent.
  "notify/readback/*",
] as const;

// "other": a key that is no run object, so it is in neither list and never in an objects list.
export type StateKeyClass = "write_once" | "overwritable" | "other";

// The class of every key the layout names, by name.
export const STATE_KEY_CLASS = {
  runs: "write_once",
  manifest: "write_once",
  post: "write_once",
  runDelivery: "write_once",
  runStart: "write_once",
  runFailure: "write_once",
  objects: "write_once",
  telemetry: "write_once",
  checkpoint: "write_once",
  excluded: "write_once",
  revocations: "write_once",
  scopedHistory: "write_once",
  ruleSummary: "write_once",
  // Written with if-none-match, once per field table; outside the bucket's write-once prefixes, so the client holds it.
  rulesUpgrade: "other",
  runCases: "write_once",
  runAdvisoryCases: "write_once",
  runContain: "write_once",
  casesCurrent: "overwritable",
  liveSnapshot: "overwritable",
  blastSweep: "overwritable",
  died: "write_once",
  unrecorded: "write_once",
  diedFound: "write_once",
  countersDir: "write_once",
  counters: "write_once",
  runsRequested: "other",
  alertTest: "other",
  runRequested: "other",
  snapshot: "write_once",
  dashboardProposals: "overwritable",
  emberScan: "write_once",
  readObservations: "write_once",
  findings: "write_once",
  evidence: "write_once",
  aggregates: "overwritable",
  excludedIndex: "overwritable",
  resolvedIndex: "overwritable",
  llmCache: "other",
  ledgerHead: "overwritable",
  caseNotices: "overwritable",
  caseNoticeIntents: "write_once",
  caseNoticeIntent: "write_once",
  caseNoticeOutbox: "overwritable",
  // Conditional claims outside the run's normal overwrite set.
  advisoryNoticeOutbox: "other",
  delivery: "overwritable",
  posture: "overwritable",
  postureLive: "overwritable",
  courierKey: "overwritable",
  readbackSent: "overwritable",
  authorityLkg: "overwritable",
  knowledgeState: "overwritable",
  vulnsView: "write_once",
  vulnsInventory: "write_once",
  vulnsOpen: "overwritable",
  firstMatchView: "overwritable",
  firstMatchKnowledge: "overwritable",
  cadence: "other",
  dashboardIndex: "overwritable",
  dashboardRun: "overwritable",
  dashboardHistory: "overwritable",
  dashboardCurrent: "overwritable",
  dashboardRunInput: "overwritable",
  dashboardAccountReads: "overwritable",
  dashboardExtras: "overwritable",
  dashboardReadManagement: "overwritable",
  consoleHead: "other",
  consoleRuns: "other",
  consoleRun: "other",
  consolePreviewRun: "other",
  consoleMeasureRun: "other",
  previews: "other",
  preview: "other",
  consoleDecision: "other",
  consoleOperatorsHead: "other",
  consoleEnrolment: "other",
  consoleIntentKey: "other",
  a17Path: "other",
  agentMemory: "write_once",
  agentRun: "write_once",
  agentAddendum: "write_once",
  agentFlight: "write_once",
  agentLaneProbe: "overwritable",
  agentLaneAllowance: "overwritable",
  agentInvocation: "write_once",
  agentStarted: "write_once",
} as const satisfies Record<keyof typeof stateKeys, StateKeyClass>;

// The instance prefix, then an optional profile prefix, then the key's own path.
const SCOPED_KEY_RE = /^wardensec\/[a-z0-9-]{1,32}\/(?:profiles\/[a-z]+\/)?(.*)$/;

// The class of one full state key. A key outside any instance prefix is "other": it is no run object of ours.
export function stateKeyClass(key: string): StateKeyClass {
  const rest = SCOPED_KEY_RE.exec(key)?.[1];
  if (rest === undefined) return "other";
  if (WRITE_ONCE_PREFIXES.some((p) => rest.startsWith(p))) return "write_once";
  const overwritable = OVERWRITABLE_KEYS.some((k) => (k.endsWith("/*") ? rest.startsWith(k.slice(0, -1)) : rest === k));
  return overwritable ? "overwritable" : "other";
}

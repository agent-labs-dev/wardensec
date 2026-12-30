import { REGION } from "../authority/kernel/kinds/read.js";
import type { GlobalStackObservation } from "../install/deployment-state.js";
import {
  ADOPTION_READS,
  type AdoptionMismatch,
  type AdoptionRead,
  adoptionMismatchDetail,
  isAdoptionMismatch,
  matchesWaitingForAdoptionRead,
} from "./adoption-proof.js";
import type { GateCode } from "./api.js";
import { DEFEND_CREATE_STACKS, type DefendCreateFailure } from "./defend-create-failure.js";
import { type DefendDeployment, MAX_DEFEND_DETAIL, MAX_DEFEND_NOTICES } from "./defend-deployment.js";
import { GATE_DRIFT_PARAMS } from "./derived/index.js";
import type { DoorRow } from "./door.js";
import type { GateStack, GuidedStep } from "./effective.js";
import { JOURNAL_PREFIX, runOf } from "./lease.js";

// The reconcile journal: `gate/reconcile/<seq>.json` in the release bucket, one per run, written once
// by the gate and read by the console's Settings rows, which take a gate row's state from it and from nothing else
// (WIRING-AUDIT). Every run names every record the effective state rests on, so the newest run that folded is the whole
// answer; a degraded run applied nothing and says so, and the reader looks past it.

/** One record's outcome in a journal entry (the console's JournalEntry, src/console/pages/settings/state.ts). */
export interface JournalRecord {
  readonly authority?: "gate" | "applier";
  readonly proving_intent?: string;
  readonly record_sha256: string;
  readonly outcome: "applied" | "refused" | "recorded";
  readonly refusal?: GateCode;
  readonly retry_nonce?: string;
  readonly evidence?: AdoptionMismatch;
  readonly published_at_ms?: number;
}

export function isParameterRefusal(r: JournalRecord): boolean {
  return (
    r.outcome === "refused" &&
    (r.retry_nonce !== undefined ||
      r.refusal === "GATE_PARAM_UNSUPPORTED" ||
      r.refusal === "GATE_PARAM_TRANSITION" ||
      r.refusal === "GATE_PARAM_PREREQUISITE")
  );
}

export interface JournalPlan {
  /** A gate stack, `member-defend` for an update of the member-defend StackSet's instances or the hub's own
   * member-defend stack, `chart` for a kube.plan and kube.apply of an adopted release's chart (plan_sha256 is then the
   * kube plan's), `defend-cluster` for a Defend cluster stack and `defend-confirm` for the confirm topic's
   * subscriptions (plan_sha256 null).
   */
  readonly stack: GateStack | "member-defend" | "chart" | "defend-cluster" | "defend-confirm" | "defend-pager";
  readonly plan_sha256: string | null;
  readonly executed: boolean;
  readonly refusals: readonly GateCode[];
}

export const ADOPTION_PHASES = [
  "applying",
  "delivered",
  "watching",
  "held",
  "settled",
  "rolling_back",
  "rolled_back",
] as const;
export type AdoptionPhase = (typeof ADOPTION_PHASES)[number];

/**
 * (health-rollback.ts): the adoption as the bell left it, in `gate/reconcile/<seq>.json`. Hashes, a phase, times and
 * codes only.
 */
export interface AdoptionJournal {
  readonly missing_read?: AdoptionRead;
  /** The `release.adopt` the gate is acting on; null for genesis's release. */
  readonly record_sha256: string | null;
  /** The release the gate has delivered (or is delivering, in `applying`). */
  readonly release_sha256: string;
  /** The adopted release that ran before it: the rollback target; null when none is known. */
  readonly previous_sha256: string | null;
  /** The rollback identity was measured before the union. Absent on historical journal rows. */
  readonly previous_proven?: true;
  /** In `rolled_back`: the release that failed and was taken out. */
  readonly rolled_back_from: string | null;
  /** The plan whose union completed (the narrow follows it); null before. */
  readonly kube_plan_sha256: string | null;
  readonly phase: AdoptionPhase;
  /** When the phase began (for `watching`, when the union completed). */
  readonly since_ms: number;
  readonly code: GateCode | null;
}

export interface InstallStackObservation {
  readonly enabled_regions?: readonly string[];
  readonly hub_global?: GlobalStackObservation;
  readonly at_ms: number;
  readonly states: Readonly<Partial<Record<GateStack, string>>>;
  readonly resources?: Readonly<Partial<Record<GateStack, readonly { logical: string; type: string }[]>>>;
  readonly resource_counts?: Readonly<Partial<Record<GateStack, number | null>>>;
}

const STACK_STATE = /^(?:absent|unread|[A-Z][A-Z_]{1,50})$/;
/** The stacks the reconcile's CloudFormation read observes (head-wiring observeStacks), by their short keys. */
const OBSERVED_STACKS: ReadonlySet<string> = new Set<GateStack>([
  "base",
  "gate",
  "hub",
  "hubGlobal",
  "edge",
  "address",
  "cluster",
  "runtime",
]);
/** Three missed 15-minute reconciles: an older stack read is not known any more, never still current. */
export const STACK_OBSERVATION_MAX_AGE_MS = 45 * 60_000;
/** CloudFormation's per-stack resource quota; a paged stack observation records up to this many rows. */
export const STACK_OBSERVATION_MAX_RESOURCES = 500;
const STACK_OBSERVATION_SKEW_MS = 5 * 60_000;

/** `gate/reconcile/<seq>.json`. Codes, hashes and names. Failure reasons are bounded and redacted. */
export interface ReconcileJournal {
  readonly v: 1;
  readonly seq: number;
  readonly at_ms: number;
  readonly outcome: "ran" | "degraded";
  readonly stack_observation?: InstallStackObservation;
  /** Every record the effective state rests on, each with what came of it this run. */
  readonly records: readonly JournalRecord[];
  readonly pending_attempts?: readonly { record_sha256: string; retry_nonce?: string }[];
  readonly plans: readonly JournalPlan[];
  readonly member_fences?: readonly {
    readonly account: string;
    readonly policy: "available" | "enrolled" | "administrator_required";
  }[];
  /** The value hash of each derived parameter as this run left it, by stack: the next run's drift baseline. */
  readonly written: Readonly<Record<string, Readonly<Record<string, string>>>>;
  /** `<stack>.<Parameter>` of each drifted value. */
  readonly drift: readonly string[];
  readonly refusals: readonly { readonly code: GateCode; readonly detail: string }[];
  /** Guided steps the run reported instead of failing (a cluster that refuses access entries); absent if none. */
  readonly steps?: readonly GuidedStep[];
  /** each door user's state as this run left it (door.ts); absent when the gate keeps no door. */
  readonly doors?: readonly DoorRow[];
  /** the sign-in client's callback URLs as this run read or updated them; absent when no edge pool is wired. */
  readonly sign_in_callbacks?: readonly string[];
  /** each confirmed keeper's confirmation subscription as this run read it; absent while Defend is off. */
  readonly confirm?: readonly ConfirmRow[];
  /** the first keeper's subscription on the pager topic as this run read it; absent when none is wanted or held. */
  readonly pager?: readonly ConfirmRow[];
  /** the adopted release's delivery, watch and any automatic rollback (health-rollback.ts); absent before any. */
  readonly adoption?: AdoptionJournal;
  readonly adoption_progress?: AdoptionJournal;
  readonly last_verified_adoption?: { readonly at_ms: number; readonly adoption: AdoptionJournal };
  /** First failed Defend create, as the gate read the stack and redacted its reason. */
  readonly defend_create_failure?: DefendCreateFailure;
  readonly defend_deployment?: DefendDeployment;
}

const STEP_SUBJECT =
  /^arn:aws(?:-[a-z]+)*:eks:[a-z]{2}(?:-[a-z]+)+-[0-9]:[0-9]{12}:cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;

/** A guided step as the gate writes it, or null: closed check and reason, the subject a cluster ARN. */
function readStep(v: unknown): GuidedStep | null {
  if (typeof v !== "object" || v === null) return null;
  const o = v as Record<string, unknown>;
  if (Object.keys(o).length !== 3 || o.check !== "eks_access_entries") return null;
  if (o.reason !== "mode_config_map" && o.reason !== "cluster_unread") return null;
  if (typeof o.subject !== "string" || !STEP_SUBJECT.test(o.subject)) return null;
  return { check: o.check, subject: o.subject, reason: o.reason };
}

const HEX64 = /^[0-9a-f]{64}$/;
const CODE = /^[A-Z][A-Z_]{2,63}$/;
const hexOrNull = (v: unknown) => v === null || (typeof v === "string" && HEX64.test(v));

/** The adoption as the gate writes it, or null: hashes, a closed phase, a time and a code. */
export function readAdoption(v: unknown): AdoptionJournal | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const keys = [
    "record_sha256",
    "release_sha256",
    "previous_sha256",
    "rolled_back_from",
    "kube_plan_sha256",
    "phase",
    "since_ms",
    "code",
  ];
  if (ADOPTION_READS.some((read) => read === o.missing_read)) keys.push("missing_read");
  if (o.previous_proven === true) keys.push("previous_proven");
  if (Object.keys(o).length !== keys.length || !keys.every((k) => Object.hasOwn(o, k))) return null;
  const ok =
    hexOrNull(o.record_sha256) &&
    typeof o.release_sha256 === "string" &&
    HEX64.test(o.release_sha256) &&
    hexOrNull(o.previous_sha256) &&
    hexOrNull(o.rolled_back_from) &&
    hexOrNull(o.kube_plan_sha256) &&
    (ADOPTION_PHASES as readonly unknown[]).includes(o.phase) &&
    Number.isSafeInteger(o.since_ms) &&
    (o.code === null || (typeof o.code === "string" && CODE.test(o.code)));
  return ok ? (o as unknown as AdoptionJournal) : null;
}

/** Reads one journal entry; null when it is not one the gate wrote. */
export function readJournal(bytes: Uint8Array | null): ReconcileJournal | null {
  if (bytes === null) return null;
  try {
    const j = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as Partial<ReconcileJournal>;
    const ok =
      j.v === 1 &&
      typeof j.seq === "number" &&
      Number.isSafeInteger(j.seq) &&
      (j.outcome === "ran" || j.outcome === "degraded") &&
      Array.isArray(j.records) &&
      typeof j.written === "object" &&
      j.written !== null &&
      !Array.isArray(j.written) &&
      (j.steps === undefined || Array.isArray(j.steps)) &&
      (j.sign_in_callbacks === undefined ||
        (Array.isArray(j.sign_in_callbacks) &&
          j.sign_in_callbacks.length <= 16 &&
          j.sign_in_callbacks.every((u) => typeof u === "string" && u.length <= 512))) &&
      (j.member_fences === undefined ||
        (Array.isArray(j.member_fences) &&
          j.member_fences.length <= 1000 &&
          j.member_fences.every(
            (m) =>
              m &&
              typeof m.account === "string" &&
              /^[0-9]{12}$/.test(m.account) &&
              (m.policy === "available" || m.policy === "enrolled" || m.policy === "administrator_required"),
          ))) &&
      (j.adoption === undefined || readAdoption(j.adoption) !== null) &&
      (j.adoption_progress === undefined || readAdoption(j.adoption_progress) !== null) &&
      (j.last_verified_adoption === undefined ||
        (typeof j.last_verified_adoption === "object" &&
          j.last_verified_adoption !== null &&
          Number.isSafeInteger(j.last_verified_adoption.at_ms) &&
          readAdoption(j.last_verified_adoption.adoption) !== null));
    if (!ok) return null;
    if (j.steps === undefined) return j as ReconcileJournal;
    const steps = (j.steps as unknown[]).map(readStep).filter((x): x is GuidedStep => x !== null);
    return { ...(j as ReconcileJournal), steps };
  } catch {
    return null;
  }
}

/** How many of the newest runs the reader looks through for one that folded. */
export const JOURNAL_LOOKBACK = 8;

/** One Settings row's view of the journal: the record and what came of it (console settings state.ts JournalEntry). */
export interface JournalView {
  readonly published_at_ms?: number;
  /** Time of the reconcile run reporting the refusal. */
  readonly observed_at_ms?: number;
  readonly record_sha256: string;
  readonly outcome: "applied" | "refused" | "pending" | "recorded";
  readonly refusal?: string;
  readonly retry_nonce?: string;
}

/**
 * Where a keeper's four confirmation words can reach them, never the address: `confirmed` (the confirm topic holds
 * their confirmed subscription), `pending` (AWS sent the subscription confirmation, not followed yet), `unproved` (the
 * gate could not open their channel), `missing` (no e-mail confirmation address), `unread` (the topic was not read).
 */
export const CONFIRM_STATES = Object.freeze(["confirmed", "pending", "unproved", "missing", "unread"] as const);
export type ConfirmState = (typeof CONFIRM_STATES)[number];
export interface ConfirmRow {
  readonly keeper_id: string;
  readonly state: ConfirmState;
}

const KEEPER = /^k_[0-9A-HJKMNP-TV-Z]{26}$/;

/** The latest readable account enrollment observation from the Defend reconciliation. */
export async function readJournalMemberFences(source: JournalSource): Promise<ReconcileJournal["member_fences"]> {
  const keys = await source.list(JOURNAL_PREFIX, JOURNAL_LOOKBACK);
  for (const key of [...keys].sort()) {
    if (runOf(JOURNAL_PREFIX, key) === null) continue;
    const j = readJournal(await source.get(key));
    if (j?.outcome === "ran") return j.member_fences;
  }
  return undefined;
}

/** One run's confirm rows (none when it read no confirmation topic: degraded, stopped early, Defend off). */
export interface ConfirmRun {
  readonly at_ms: number;
  readonly rows: readonly ConfirmRow[];
}

/**
 * Every readable run within the lookback, newest first, each with its confirm rows: the newest says the state now, and the
 * newest at or before a mail says the state it was sent into. Null when no run is readable.
 */
export async function readJournalConfirm(source: JournalSource): Promise<readonly ConfirmRun[] | null> {
  const keys = await source.list(JOURNAL_PREFIX, JOURNAL_LOOKBACK);
  const runs: ConfirmRun[] = [];
  for (const key of keys) {
    if (runOf(JOURNAL_PREFIX, key) === null) continue;
    const j = readJournal(await source.get(key));
    if (j === null || !Number.isSafeInteger(j.at_ms)) continue;
    const rows = (Array.isArray(j.confirm) ? (j.confirm as readonly Partial<ConfirmRow>[]) : []).filter(
      (r): r is ConfirmRow =>
        typeof r?.keeper_id === "string" &&
        KEEPER.test(r.keeper_id) &&
        (CONFIRM_STATES as readonly string[]).includes(String(r.state)),
    );
    runs.push({ at_ms: j.at_ms, rows });
  }
  runs.sort((a, b) => b.at_ms - a.at_ms);
  return runs.length === 0 ? null : runs;
}

/** The release bucket's gate/reconcile/ prefix as the console role reads it: a listing of the newest keys, one get. */
export interface JournalSource {
  list(prefix: string, max: number): Promise<readonly string[]>;
  get(key: string): Promise<Uint8Array | null>;
}

const DEPLOYMENT_STACK_ARN =
  /^arn:aws:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/wardensec-(?:hub|defend|member-defend)\/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

/**
 * The newest completed run's observation, looked for past degraded and unreadable journals. A completed run without a
 * valid one does not prove current deployment, and no older run is asked. Judge its age by `at_ms`.
 */
export async function readDefendDeployment(source: JournalSource): Promise<DefendDeployment | null> {
  for (const key of await source.list(JOURNAL_PREFIX, JOURNAL_LOOKBACK)) {
    const seq = runOf(JOURNAL_PREFIX, key);
    if (seq === null) continue;
    const j = readJournal(await source.get(key));
    if (j?.outcome === "ran" && j.seq === seq) return deploymentOf(j);
  }
  return null;
}

function deploymentOf(j: ReconcileJournal): DefendDeployment | null {
  const d = j.defend_deployment;
  if (
    d == null ||
    !Number.isSafeInteger(d.at_ms) ||
    d.at_ms < 0 ||
    !hexOrNull(d.record) ||
    !["absent", "partial", "confirmed", "unread"].includes(d.stacks) ||
    (d.stacks === "confirmed"
      ? !Number.isSafeInteger(d.since_ms) || d.since_ms === null || d.since_ms <= 0 || d.since_ms > d.at_ms
      : d.since_ms !== null)
  )
    return null;
  if (
    d.stacks === "confirmed" &&
    (typeof d.release !== "string" ||
      !/^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]{1,32})?$/.test(d.release) ||
      !Array.isArray(d.stack_ids) ||
      d.stack_ids.length !== 3 ||
      new Set(d.stack_ids).size !== 3 ||
      d.stack_ids.some((id) => typeof id !== "string" || !DEPLOYMENT_STACK_ARN.test(id)))
  )
    return null;
  const text = (v: unknown) => typeof v === "string" && v.length <= MAX_DEFEND_DETAIL && !/[\p{Cc}\p{Cf}]/u.test(v);
  const issue = d.issue;
  if (
    issue !== undefined &&
    (issue === null || typeof issue.code !== "string" || !CODE.test(issue.code) || !text(issue.detail))
  )
    return null;
  const notices = d.notices;
  if (notices !== undefined && (!Array.isArray(notices) || notices.length > MAX_DEFEND_NOTICES || !notices.every(text)))
    return null;
  return d;
}

/** The current gate ring’s CloudFormation read, even before the first signature; null once it is too old to be current. */
export async function readStackObservation(
  source: JournalSource,
  nowMs: number,
): Promise<InstallStackObservation | null> {
  const key = (await source.list(JOURNAL_PREFIX, JOURNAL_LOOKBACK)).find((k) => runOf(JOURNAL_PREFIX, k) !== null);
  if (key === undefined) return null;
  const journal = readJournal(await source.get(key));
  const observation = journal?.stack_observation;
  if (
    journal?.seq !== runOf(JOURNAL_PREFIX, key) ||
    observation == null ||
    !Number.isSafeInteger(observation.at_ms) ||
    !Number.isFinite(new Date(observation.at_ms).getTime()) ||
    observation.at_ms > nowMs + STACK_OBSERVATION_SKEW_MS ||
    nowMs - observation.at_ms > STACK_OBSERVATION_MAX_AGE_MS ||
    !observation.states ||
    typeof observation.states !== "object" ||
    Array.isArray(observation.states)
  )
    return null;
  const states = Object.entries(observation.states);
  if (
    states.length === 0 ||
    !states.every(([key, value]) => OBSERVED_STACKS.has(key) && typeof value === "string" && STACK_STATE.test(value))
  )
    return null;
  const enabled = observation.enabled_regions;
  if (
    enabled !== undefined &&
    (!Array.isArray(enabled) ||
      enabled.length > 100 ||
      enabled.some((region) => typeof region !== "string" || !REGION.test(region)) ||
      new Set(enabled).size !== enabled.length)
  )
    return null;
  const global = observation.hub_global;
  if (
    global !== undefined &&
    (!global ||
      typeof global.id !== "string" ||
      global.id.length > 256 ||
      typeof global.role !== "string" ||
      !/^arn:aws:iam::[0-9]{12}:role\/Wardensec-Deploy(?:V2)?$/.test(global.role) ||
      typeof global.install !== "string" ||
      !/^[a-z2-7]{8}$/.test(global.install) ||
      typeof global.status !== "string" ||
      !STACK_STATE.test(global.status) ||
      !global.params ||
      typeof global.params !== "object" ||
      Array.isArray(global.params) ||
      Object.keys(global.params).length > 64 ||
      Object.entries(global.params).some(
        ([key, value]) =>
          !/^[A-Za-z0-9]{1,255}$/.test(key) || typeof value !== "string" || value.length > 4096 || value === "****",
      ))
  )
    return null;
  if (observation.resource_counts !== undefined) {
    const counts = observation.resource_counts;
    if (
      counts === null ||
      typeof counts !== "object" ||
      Array.isArray(counts) ||
      !Object.entries(counts).every(
        ([key, count]) =>
          Object.hasOwn(observation.states, key) &&
          (count === null || (Number.isSafeInteger(count) && count >= 0 && count <= 2000)),
      )
    )
      return null;
  }
  if (
    observation.resources !== undefined &&
    (observation.resources === null ||
      typeof observation.resources !== "object" ||
      Array.isArray(observation.resources) ||
      !Object.entries(observation.resources).every(
        ([key, rows]) =>
          Object.hasOwn(observation.states, key) &&
          Array.isArray(rows) &&
          rows.length <= STACK_OBSERVATION_MAX_RESOURCES &&
          rows.every(
            (row) =>
              row !== null &&
              typeof row === "object" &&
              typeof row.logical === "string" &&
              /^[A-Za-z0-9]{1,255}$/.test(row.logical) &&
              typeof row.type === "string" &&
              /^[A-Za-z0-9:]{1,120}$/.test(row.type),
          ),
      ))
  )
    return null;
  return observation;
}

/** The newest successful journal either records the settled failure or leaves it unknown. */
export async function readDefendCreateFailure(source: JournalSource): Promise<DefendCreateFailure | null> {
  for (const key of await source.list(JOURNAL_PREFIX, JOURNAL_LOOKBACK)) {
    if (runOf(JOURNAL_PREFIX, key) === null) continue;
    const j = readJournal(await source.get(key));
    if (j?.outcome !== "ran") continue;
    const f = j.defend_create_failure;
    const stack = DEFEND_CREATE_STACKS.find((name) => name === f?.stack);
    if (
      stack === undefined ||
      typeof f?.reason !== "string" ||
      f.reason.length > 240 ||
      /[\p{Cc}\p{Cf}]/u.test(f.reason)
    )
      return null;
    return { stack, reason: f.reason };
  }
  return null;
}

/**
 * The newest run that folded, as Settings rows read it; null when the gate has written no journal yet, so every gate
 * row says it waits for the install gate. A key or body the gate did not write is skipped, never trusted.
 */
export async function readJournalEntries(source: JournalSource): Promise<readonly JournalView[] | null> {
  const keys = await source.list(JOURNAL_PREFIX, JOURNAL_LOOKBACK);
  let any = false;
  let latestRefusals: Map<string, JournalRecord> | undefined;
  for (const key of keys) {
    if (runOf(JOURNAL_PREFIX, key) === null) continue;
    const j = readJournal(await source.get(key));
    if (j === null) continue;
    any = true;
    if (j.outcome !== "ran") {
      latestRefusals ??= new Map(j.records.filter((r) => r.outcome === "refused").map((r) => [r.record_sha256, r]));
      continue;
    }
    const finished = j.records
      .filter(
        (r) =>
          (r.outcome !== "refused" ||
            (r.authority !== "applier" && r.refusal !== "GATE_CHANGE_SET_FAILED") ||
            !latestRefusals ||
            (latestRefusals.get(r.record_sha256)?.refusal === r.refusal &&
              latestRefusals.get(r.record_sha256)?.retry_nonce === r.retry_nonce &&
              latestRefusals.has(r.record_sha256))) &&
          /^[0-9a-f]{64}$/.test(r.record_sha256) &&
          (r.outcome === "applied" || r.outcome === "refused" || r.outcome === "recorded"),
      )
      .map((r) =>
        r.outcome === "refused"
          ? {
              record_sha256: r.record_sha256,
              outcome: "refused" as const,
              ...(Number.isFinite(new Date(j.at_ms).getTime()) && Number.isSafeInteger(j.at_ms)
                ? { observed_at_ms: j.at_ms }
                : {}),
              refusal: String(r.refusal ?? "refused"),
              ...(r.retry_nonce ? { retry_nonce: r.retry_nonce } : {}),
            }
          : {
              record_sha256: r.record_sha256,
              outcome: r.outcome === "recorded" ? ("recorded" as const) : ("applied" as const),
              ...(typeof r.published_at_ms === "number" &&
              Number.isSafeInteger(r.published_at_ms) &&
              r.published_at_ms > 0 &&
              r.published_at_ms <= 999_999_999_999_999
                ? { published_at_ms: r.published_at_ms }
                : {}),
            },
      );
    const pending = Array.isArray(j.pending_attempts) ? j.pending_attempts : [];
    return [
      ...finished,
      ...pending
        .filter(
          (r) =>
            r && /^[0-9a-f]{64}$/.test(r.record_sha256) && !finished.some((d) => d.record_sha256 === r.record_sha256),
        )
        .map((r) => ({
          record_sha256: r.record_sha256,
          outcome: "pending" as const,
          ...(typeof r.retry_nonce === "string" && /^[A-Za-z0-9_-]{22}$/.test(r.retry_nonce)
            ? { retry_nonce: r.retry_nonce }
            : {}),
        })),
    ];
  }
  return any ? [] : null;
}

/** What Settings says about drift: the newest run that reset parameters, and which. */
export interface DriftView {
  readonly at_ms: number;
  /** `<stack>.<Parameter>`, only from the closed list of derived parameters; anything else is dropped. */
  readonly params: readonly string[];
  /**
   * Those of `params` the run did not set back: no plan of their stack executed in that run (a change set that moved
   * nothing, or a plan refused), so the stack still holds the changed value.
   */
  readonly held: readonly string[];
}

/**
 * The newest run within the lookback that found drift, as Settings reads it; null when none did or nothing was read.
 * Only names on the closed list are kept: the journal is the gate's, but the page shows nothing it cannot name.
 */
export async function readJournalDrift(source: JournalSource): Promise<DriftView | null> {
  const keys = await source.list(JOURNAL_PREFIX, JOURNAL_LOOKBACK);
  const known: ReadonlySet<string> = new Set(GATE_DRIFT_PARAMS);
  for (const key of keys) {
    if (runOf(JOURNAL_PREFIX, key) === null) continue;
    const j = readJournal(await source.get(key));
    if (j === null || j.outcome !== "ran" || !Array.isArray(j.drift)) continue;
    const params = [...new Set(j.drift.filter((d) => typeof d === "string" && known.has(d)))].sort();
    if (params.length === 0) continue;
    const plans: readonly Partial<JournalPlan>[] = Array.isArray(j.plans) ? j.plans : [];
    const setBack = new Set(plans.filter((p) => p?.executed === true).map((p) => p.stack));
    const held = params.filter((p) => !setBack.has(p.slice(0, p.indexOf(".")) as JournalPlan["stack"]));
    return { at_ms: Number.isSafeInteger(j.at_ms) ? j.at_ms : 0, params, held };
  }
  return null;
}

/** What Settings › Watching › Clusters says about access entries: the newest run's guided steps, and when. */
export interface StepsView {
  readonly at_ms: number;
  readonly steps: readonly GuidedStep[];
}

/**
 * The guided steps of the newest run within the lookback that ran; null when the gate has written nothing readable.
 * `readJournal` keeps only the closed step shape, so nothing else the object holds reaches the page.
 */
export async function readJournalSteps(source: JournalSource): Promise<StepsView | null> {
  const keys = await source.list(JOURNAL_PREFIX, JOURNAL_LOOKBACK);
  for (const key of keys) {
    if (runOf(JOURNAL_PREFIX, key) === null) continue;
    const j = readJournal(await source.get(key));
    if (j === null || j.outcome !== "ran") continue;
    return { at_ms: Number.isSafeInteger(j.at_ms) ? j.at_ms : 0, steps: j.steps ?? [] };
  }
  return null;
}

/**
 * The adoption as Install › Version reads it: from the newest run within the lookback that carries one; null when none
 * does. A body the gate did not write is skipped.
 */
export interface AdoptionJournalView {
  readonly at_ms: number;
  readonly adoption: AdoptionJournal;
  readonly lastVerified?: true;
  readonly proofDetail?: string;
  readonly refusal?: GateCode;
}

async function* journalAdoptions(source: JournalSource): AsyncGenerator<AdoptionJournalView> {
  const keys = await source.list(JOURNAL_PREFIX, JOURNAL_LOOKBACK);
  for (const key of keys) {
    if (runOf(JOURNAL_PREFIX, key) === null) continue;
    const j = readJournal(await source.get(key));
    if (j === null) continue;
    // The working phase can resume a rollout but cannot describe its result to a reader.
    const progress = j.outcome === "ran" ? j.adoption_progress : undefined;
    const previous = j.adoption === undefined && progress === undefined;
    const observation =
      j.adoption ?? (progress && { ...progress, phase: "applying" as const }) ?? j.last_verified_adoption?.adoption;
    if (observation === undefined) continue;
    const sha = observation.record_sha256;
    const row = j.records.find((r) => r.record_sha256 === sha);
    const waiting =
      Array.isArray(j.refusals) &&
      j.refusals.find((r) => {
        if (r.code !== "GATE_ADOPT_HEALTH_UNPROVEN" || typeof r.detail !== "string") return false;
        const signed = /([0-9a-f]{64})\.$/.exec(r.detail)?.[1];
        return (
          signed !== undefined &&
          signed === sha &&
          ADOPTION_READS.some((read) =>
            [false, true].some((refused) => matchesWaitingForAdoptionRead(r.detail as string, signed, read, refused)),
          )
        );
      })?.detail;
    const proofDetail =
      waiting ||
      (row?.outcome === "refused" && isAdoptionMismatch(row.evidence)
        ? adoptionMismatchDetail(row.evidence)
        : undefined);
    yield {
      at_ms: previous ? (j.last_verified_adoption?.at_ms ?? 0) : j.at_ms,
      adoption: observation,
      ...(previous ? { lastVerified: true as const } : {}),
      ...(proofDetail ? { proofDetail } : {}),
      ...(row?.outcome === "refused" && row.refusal && CODE.test(row.refusal) ? { refusal: row.refusal } : {}),
    };
  }
}

export async function readJournalAdoption(source: JournalSource): Promise<AdoptionJournalView | null> {
  for await (const view of journalAdoptions(source)) return view;
  return null;
}

/** The latest delivery observation for each signed release still visible in the journal lookback. */
export async function readJournalAdoptions(source: JournalSource) {
  const byRecord = new Map<string, AdoptionJournalView>();
  for await (const view of journalAdoptions(source)) {
    const sha = view.adoption.record_sha256;
    if (sha && !byRecord.has(sha)) byRecord.set(sha, view);
  }
  return byRecord;
}

const DOOR_STATES: readonly string[] = [
  "open",
  "invited",
  "resent",
  "not_accepted",
  "no_address",
  "mismatch",
  "removed",
  "unread",
  "held",
  "held_day",
  "created_unconfirmed",
  "attempt_unknown",
  "attempt_unrecorded",
  "notice_refused",
  "cancelled",
  "address_taken",
  "username_taken",
  "identity_conflict",
  "resend_failed",
  "mail_failed",
  "create_refused",
];
const DOOR_USER = /^wd-[A-Za-z0-9_-]{1,96}$/;

/**
 * Each door user's state as Install › Door reads it: from the newest run within the lookback that kept the door; null
 * when none did. Only `wd-` usernames and the closed states are kept; anything else is dropped.
 */
export async function readJournalDoors(
  source: JournalSource,
): Promise<{ readonly at_ms: number; readonly rows: readonly DoorRow[] } | null> {
  const keys = await source.list(JOURNAL_PREFIX, JOURNAL_LOOKBACK);
  for (const key of keys) {
    if (runOf(JOURNAL_PREFIX, key) === null) continue;
    const j = readJournal(await source.get(key));
    if (j === null || !Array.isArray(j.doors)) continue;
    const rows = j.doors.filter(
      (r): r is DoorRow =>
        typeof r === "object" &&
        r !== null &&
        typeof r.username === "string" &&
        DOOR_USER.test(r.username) &&
        DOOR_STATES.includes(r.state) &&
        hexOrNull(r.record_sha256),
    );
    return { at_ms: Number.isSafeInteger(j.at_ms) ? j.at_ms : 0, rows };
  }
  return null;
}

export async function readJournalSignInCallbacks(source: JournalSource): Promise<readonly string[] | null> {
  const keys = await source.list(JOURNAL_PREFIX, JOURNAL_LOOKBACK);
  for (const key of keys) {
    if (runOf(JOURNAL_PREFIX, key) === null) continue;
    const j = readJournal(await source.get(key));
    if (j?.outcome === "ran" && Array.isArray(j.sign_in_callbacks)) return j.sign_in_callbacks;
  }
  return null;
}

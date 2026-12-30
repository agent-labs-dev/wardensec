import type { FoldState } from "../authority/kernel/fold.js";
import { TIME_BOXED_PARAMS } from "../authority/kernel/kinds/install-params.js";
import type { GlobalStackObservation } from "../install/deployment-state.js";
import { redactString } from "../redact/log-text.js";
import { ECS_WEBHOOK_PREFIX } from "../runtime/ecs-paths.js";
import { adoptionProofResult, proven, unprovedGate } from "./adoption-proof.js";
import type { GateCode, GateIssue, GateResponse, ReconcileNotice } from "./api.js";
import type { ApplyResult, StackPlanResult } from "./apply/apply.js";
import { carriedDrift, sealDrift, signedState } from "./apply/carry.js";
import { installationHold } from "./decommission.js";
import type { DefendCreateFailure } from "./defend-create-failure.js";
import {
  DEFEND_PLAN_PREFIX,
  type DefendDeployment,
  MAX_DEFEND_DETAIL,
  MAX_DEFEND_NOTICES,
  PROTECTED_LIST_REMEDY,
} from "./defend-deployment.js";
import type { ConfirmSubscriptionPlan, DefendDeploy, DefendStackPlan } from "./derived/defend.js";
import { type DefendInstance, defendInstances } from "./derived/defend-targets.js";
import { DERIVERS, GATE_DRIFT_PARAMS } from "./derived/index.js";
import { type DoorDeps, type DoorOutcome, reconcileDoors } from "./door.js";
import {
  type Deriver,
  type EffectiveParam,
  type EffectiveState,
  effectiveState,
  type GateStack,
  ownClusterArn,
  paramSha256,
  type SeenCluster,
} from "./effective.js";
import type { AdoptionInput, AdoptionOutcome } from "./health-rollback.js";
import {
  type ConfirmRow,
  type InstallStackObservation,
  isParameterRefusal,
  type JournalPlan,
  type JournalRecord,
  type ReconcileJournal,
  readJournal,
} from "./journal.js";
import {
  type PublishedJournalRow,
  publishJournalRows,
  type RowProposals,
  type VerifiedFailureFor,
  type VerifiedOutcomeFor,
} from "./journal-publication.js";
import {
  type GateStore,
  JOURNAL_PREFIX,
  journalKey,
  newest,
  rungDuring,
  sequenceKey,
  type Take,
  takeLease,
  takeNext,
} from "./lease.js";
import {
  appliedPushStages,
  effectiveWebhookHosts,
  type PushStagedPort,
  planPushStaged,
  projectWebhookHost,
} from "./openings.js";
import {
  ATTEMPT_WRITE_FAILED,
  attemptCode,
  attemptKey,
  beginAttempt,
  finishRecord,
  gateDecision,
  observationAttempt,
  recordDecision,
  refuseRecord,
  stageExecutionKey,
  UNKNOWN_ATTEMPT,
  writerPending,
} from "./record-refusal.js";
import type { SignedBaseline } from "./release-baseline.js";
import { SETTLED_STATUSES } from "./stack-status.js";
import { verifiesApproval, verifiesTerminalFailure } from "./verified-outcome.js";

// The bell: `{op: "reconcile"}`, no field. It takes the lease (lease.ts), folds the ledger, computes the effective
// state (effective.ts) and drives every live stack to it through the same `plan` and `apply` every other change takes:
// it never writes a parameter any other way, and it keeps every check those steps make. A live value that equals
// neither the effective state nor what the last reconcile wrote is drift: reported (GATE_DRIFT, naming the stack and
// parameter, never the value) and overwritten, because the ledger, not the live stack, is the source of truth. Each run
// writes `gate/reconcile/<seq>.json`, which releases its lease and is the one thing a Settings row reads (2.3 item 4).
// A ring during the run is run once more.
//
// One exception to "the bell only moves stacks" (-8): the Defend stacks an effective, signed `defend.enable` names are
// created by it, behind the same plan and consent (GATE_NEEDS_DEFEND without that record).
//
// Nothing a caller sent reaches this code: the request has no field, and the EventBridge rule hands the gate a fixed
// input, never the S3 event. A flood of rings costs one reconcile at a time and a queued flag.

export function defendDecisionSha(state: FoldState): string | null {
  return (
    state.defend?.on?.by ??
    state.defend?.off_by ??
    (state.defend?.on?.source === "genesis" ? (state.install?.genesis_hash ?? null) : null)
  );
}

export function adoptionDecision(record: NonNullable<AdoptionOutcome["record"]>) {
  const sha = record.record_sha256;
  if ("proof" in record) return adoptionProofResult(sha, record.proof);
  if (record.refusal === null) return adoptionProofResult(sha, proven);
  if (record.refusal === "GATE_CODE_MISMATCH") return adoptionProofResult(sha, unprovedGate);
  return {
    record:
      writerPending(record.refusal) || record.refusal === "GATE_PARAM_NOT_READ"
        ? null
        : { record_sha256: sha, outcome: "refused" as const, refusal: record.refusal },
    issue: null,
  };
}

export type MemberDefendRead = string | { readonly region: string; readonly status: "OUTDATED" | "INOPERABLE" };

/** A non-current instance cannot prove enrollment. A healthy Region must not hide a failed
 * Region of the same account, and an active or unknown operation still holds the pass. */
export function observeMemberInstance(
  members: Map<string, MemberDefendRead>,
  account: string,
  region: string,
  status: string | null,
  enabled: string,
): boolean {
  const prior = members.get(account);
  if (status === "OUTDATED" || status === "INOPERABLE") {
    if (typeof prior !== "object" || status === "INOPERABLE") members.set(account, { region, status });
  } else if (status === "CURRENT") {
    if (typeof prior !== "object") members.set(account, prior === undefined || prior === enabled ? enabled : "");
  } else return false;
  return true;
}

export interface ReconcileDeps {
  readonly verifiedOutcome?: VerifiedOutcomeFor;
  readonly verifiedFailure?: VerifiedFailureFor;
  readonly currentRefusals?: (state: FoldState) => readonly JournalRecord[];
  readonly recipientWait?: (record: string) => GateIssue | null;
  readonly recipientRecord?: (state: FoldState) => string | null;
  readonly recipientRefusal?: (state: FoldState, issue: { code: GateCode; detail: string }) => Promise<void>;
  readonly parameterExecution?: (
    sha: string,
    stack: GateStack,
  ) => Promise<"applied" | "failed" | "pending" | { nonce: string } | null>;
  readonly parameterStartingHash?: (
    state: FoldState,
    stack: GateStack,
    name: string,
    sha: string,
  ) => string | undefined;
  /**
   * Whether the signed change that carries this stack's value still waits for the applier. The applier's evidence is
   * read now: unread, refused or already applied answers false. Absent: every difference is told.
   */
  readonly parameterWaiting?: (sha: string, stack: GateStack) => Promise<boolean>;
  /** Absent: the ledger's own rows. */
  readonly signedBaseline?: (state: FoldState, stack: GateStack) => Promise<SignedBaseline>;
  readonly holdRefusedParam?: (state: FoldState, param: EffectiveParam) => void;
  readonly preserveSlots?: (state: FoldState) => boolean;
  readonly parameterRefusals?: (state: FoldState) => readonly JournalRecord[];
  readonly signInCallbacks?: () => readonly string[] | undefined;
  readonly store: GateStore;
  readonly now: () => number;
  /** Milliseconds this invocation has left; a second run starts only with RUN_BUDGET_MS of it. */
  readonly timeLeftMs?: () => number;
  /**
   * How long until a deploy window this run left sealed can take its second read, or null when it left none. The read
   * must come from a later applier invocation, so the bell waits it out and runs again when the time allows.
   */
  readonly sealedWait?: () => Promise<number | null>;
  readonly sleep?: (ms: number) => Promise<void>;
  /** The kernel's fold of the authority ledger, read by the gate itself. */
  readonly fold: () => Promise<FoldState>;
  /** A degraded fold's cause and commitment prints, as the refusal says them; absent, the fixed words alone. */
  readonly degraded?: (state: FoldState) => string;
  readonly homeRegion: string;
  /** The cluster the gate template names (CLUSTER_ARN): Warden's own when genesis carries no hub facts. */
  readonly clusterArn?: string;
  readonly onEcs?: boolean;
  /** The account's enabled regions (account:ListRegions), read by the gate; a failed read is null. */
  readonly enabledRegions?: () => Promise<readonly string[]>;
  /**
   * The hub account's IAM roles and users by unique id (RoleId / UserId → ARN), read by the gate. Read only when a
   * protected identity in effect is named by unique id; a failed read is null and refuses the member-defend plan.
   */
  readonly principals?: () => Promise<ReadonlyMap<string, string>>;
  /** Reads the identities the next Turn on review names, while one is due; false when they could not be read. */
  readonly reviewIdentities?: (state: FoldState) => Promise<boolean>;
  /** Services signed Pager tests and reads provider acceptance for the journal. */
  readonly readPagerTests?: (state: FoldState) => Promise<readonly JournalRecord[]>;
  /** An email opening, proved against the channel fingerprint before any use in effective.ts. */
  readonly channelOpening?: (
    channel_id: string,
  ) => Promise<{ readonly address: string; readonly nonce: string } | null>;
  /**
   * The EKS clusters the gate can read, each with its authentication mode, through the member read roles; a failed
   * read is null and the cluster rows derive nothing.
   */
  readonly clusters?: () => Promise<readonly SeenCluster[]>;
  /** The member template's live parameters in one account and Region, or null when that stack instance is unread. */
  readonly memberLive?: (account: string, region: string) => Promise<Readonly<Record<string, string>> | null>;
  /** Why this run sent nothing of an effective return to an older release; null when none is held. */
  readonly returnHold?: () => GateIssue | null;
  /** The stacks the bell drives, in order. Only a stack that exists is driven: the bell never creates one. */
  readonly derived?: (state: FoldState, effective: EffectiveState) => void;
  readonly stacks: readonly GateStack[];
  readonly observeStacks?: () => Promise<InstallStackObservation>;
  readonly observedGlobalStack?: () => GlobalStackObservation | null;
  /** A stack's live parameter values (DescribeStacks), or null when the stack does not exist. */
  readonly live: (stack: GateStack) => Promise<Readonly<Record<string, string>> | null>;
  /**
   * A stack's status (DescribeStacks `StackStatus`), or null when the stack does not exist. Absent while unwired: what
   * a status decides (the hub's DefendEnabled) is then unread and derives nothing.
   */
  readonly stackStatus?: (stack: GateStack) => Promise<string | null>;
  /** Status and parameters from the same DescribeStacks response, for a writer result. */
  readonly parameterReadback?: (
    stack: GateStack,
  ) => Promise<{ readonly status: string; readonly params: Readonly<Record<string, string>> } | null>;
  /**
   * `plan` (3.9.3, apply.ts `planStackOp`) for one stack with these derived values as its keeper choices, each counted
   * as signed by the effective state at the hash given.
   */
  readonly plan: (r: {
    readonly stack: GateStack;
    readonly keeper_params: Readonly<Record<string, string>>;
    readonly signed: Readonly<Record<string, string>>;
  }) => Promise<StackPlanResult>;
  /** `apply` (3.9.4, apply.ts `applyOp`) of a stored plan by its hash. */
  readonly apply: (plan_sha256: string) => Promise<ApplyResult>;
  readonly derivers?: readonly Deriver[];
  /** Optional template-bound parameters owned by the installed gate, including defaults that have no keeper row. */
  readonly extraParams?: (state: FoldState, live: ReconcileDeps["live"]) => Promise<readonly EffectiveParam[]>;
  /**
   * The member-defend StackSet (`wardensec-member-defend`): `live` reads each account's DefendEnabled as its instance
   * holds it, or null when the StackSet does not exist (the bell never creates one); `update` sets these instances'
   * DefendEnabled and answers whether the operation succeeded. Absent while unwired: then a run with Defend targets to
   * drive refuses the `scope.accounts` records GATE_OP_UNAVAILABLE and touches nothing.
   */
  readonly memberApproval?: () => string | null;
  readonly memberDefend?: {
    readonly live: () => Promise<ReadonlyMap<string, MemberDefendRead> | "pending" | null>;
    readonly fenceReady?: (account: string) => boolean;
    /**
     * The parameters each settled instance of the account holds as its own, one per Region, from the last `live`; empty
     * unless every Region was read.
     */
    readonly protections?: (account: string) => readonly Readonly<Record<string, string>>[];
    readonly earlier?: (record: string) => Promise<boolean | "pending" | GateCode>;
    readonly update: (
      instances: readonly DefendInstance[],
      record: string | null,
    ) => Promise<boolean | "pending" | GateCode>;
  };
  readonly defendActivated?: (record: string) => Promise<boolean | "pending">;
  readonly observeDefend?: () => Promise<Pick<DefendDeployment, "stacks" | "since_ms" | "stack_ids" | "release">>;
  readonly defendCreateFailure?: () => Promise<DefendCreateFailure | null>;
  /**
   * (-8): the Defend stacks an effective `defend.enable` deploys and a `defend.disable` turns off (derived/defend.ts).
   * `live` reads a stack's parameters, null when absent, `{}` when a failed create left it; `plan` plans it, reading
   * every other parameter from the estate (consent refuses the Defend stack without an effective defend.enable,
   * GATE_NEEDS_DEFEND); `apply` applies the stored plan. `subscribed` reads a topic's e-mail endpoints (the confirm
   * topic unless named), lower-cased (null when unread); `subscribe` subscribes one address to its plan's topic,
   * confirmed with AuthenticateOnUnsubscribe. Absent while unwired, a Defend record in effect is refused
   * GATE_OP_UNAVAILABLE and nothing is touched.
   */
  readonly defendDeploy?: {
    readonly earlier?: (
      p: DefendStackPlan,
      record: string,
    ) => Promise<"failed" | "pending" | "unseen" | "applied" | null>;
    readonly live: (p: DefendStackPlan) => Promise<Readonly<Record<string, string>> | null>;
    readonly status?: (p: DefendStackPlan) => Promise<string | null>;
    readonly plan: (p: DefendStackPlan) => Promise<StackPlanResult>;
    readonly subscribed: (topic?: ConfirmSubscriptionPlan["topic"]) => Promise<ReadonlySet<string> | null>;
    /** `applied_id` is DefendDeploy.applied_id: the Subscribe carries it, so ConfirmWatcherRule does not page. */
    readonly subscribe: (s: ConfirmSubscriptionPlan, applied_id: string) => Promise<boolean | "pending">;
    /** A topic's confirmed e-mail endpoints, lower-cased (null when unread); absent, none is known. */
    readonly confirmed?: (topic?: ConfirmSubscriptionPlan["topic"]) => Promise<ReadonlySet<string> | null>;
  };
  /** Runs per invocation: the first, and once more for a ring (2.3 item 2). */
  readonly maxRuns?: number;
  /**
   * the door (door.ts), driven from the same fold every run, before genesis too. Absent, the bell keeps no door users.
   */
  readonly door?: DoorDeps;
  /**
   * Adopt (health-rollback.ts `adoptionStep` over adopt.ts): an effective `release.adopt` is delivered through the
   * hands, watched for console health and narrowed or rolled back. A port, so the bell's own closure (the gate zip's)
   * holds neither the chart renderer nor the values. Absent while unwired: the bell delivers no release and the
   * journal carries the last adoption forward unchanged.
   */
  readonly adopt?: (input: AdoptionInput, seq: number) => Promise<AdoptionOutcome>;
  /**
   * the push step's staged values (openings.ts `pushStagedPort`): each applied `secret.stage` of `notify_address` or
   * `webhook_signing_key` is opened from the notary's store, proved against its fingerprint and written to
   * `wardensec/<InstallId>/push-staged`, which the scanner alone mounts. Absent while unwired: such a record is
   * refused GATE_OP_UNAVAILABLE and nothing is written.
   */
  readonly pushStaged?: PushStagedPort;
  /** One settled, install-owned hub read after the stack step, including its outputs. */
  readonly ecsEgressHub?: () => Promise<{
    readonly params: Readonly<Record<string, string>>;
    readonly outputs: Readonly<Record<string, string>>;
  } | null>;
}

export type { JournalPlan, JournalRecord, ReconcileJournal } from "./journal.js";

export const RUN_BUDGET_MS = 6 * 60_000;
const MAX_DRIFT = 64;
/** The most clusters one run reads member stacks for; more is refused as unread (MAX_STEPS bounds the journal). */
const MAX_CLUSTERS = 500;
const MAX_STEPS = 200;
const CLUSTER_ARN =
  /^arn:aws(?:-[a-z]+)*:eks:([a-z]{2}(?:-[a-z]+)+-[0-9]):([0-9]{12}):cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;
const enc = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));

export async function lastJournal(store: GateStore): Promise<ReconcileJournal | null> {
  const top = await newest(store, JOURNAL_PREFIX);
  if (top === null) return null;
  const journal = readJournal(await store.get(journalKey(top.k)));
  if (!journal || journal.seq !== top.k) throw new Error("the install service could not verify its latest journal");
  return journal;
}

interface StackOutcome {
  readonly ok: boolean;
  readonly refusal: GateCode | null;
}

const firstCode = (r: { refusals: readonly { code: GateCode }[] }): GateCode =>
  r.refusals[0]?.code ?? "GATE_CHANGE_SET_FAILED";

/** What `readEffective` reads: the estate the derivers take, each read failing quiet to null. */
export type EffectiveReads = Pick<
  ReconcileDeps,
  | "preserveSlots"
  | "recipientRefusal"
  | "homeRegion"
  | "clusterArn"
  | "onEcs"
  | "enabledRegions"
  | "principals"
  | "channelOpening"
  | "clusters"
  | "memberLive"
  | "stacks"
  | "live"
  | "stackStatus"
  | "derivers"
> & { readonly pushStaged?: Pick<PushStagedPort, "get"> };

export { SETTLED_STATUSES };

/**
 * The effective state of a folded ledger at `at_ms` (effective.ts) over the estate reads the bell takes. Every plan the gate makes, not only the bell's, counts a deriver-owned parameter as signed by this
 * derivation.
 */
export async function readEffective(deps: EffectiveReads, state: FoldState, at_ms: number): Promise<EffectiveState> {
  const quiet = async <T>(read: (() => Promise<T>) | undefined): Promise<T | null> => {
    try {
      return read === undefined ? null : await read();
    } catch {
      return null;
    }
  };
  const enabled = await quiet(deps.enabledRegions);
  // The clusters, and the member stack instance of each one's account and Region (and Warden's own): bounded,
  // so a flood of clusters costs one refusal, not a read per cluster.
  const read = deps.onEcs === true ? [] : await quiet(deps.clusters);
  const clusters = read === null || read.length > MAX_CLUSTERS ? null : read;
  const member_live = new Map<string, Readonly<Record<string, string>> | null>();
  if (deps.onEcs !== true && clusters !== null && deps.memberLive !== undefined) {
    const memberLive = deps.memberLive;
    for (const arn of [...clusters.map((c) => c.arn), ownClusterArn(state, deps.clusterArn) ?? ""]) {
      const m = CLUSTER_ARN.exec(arn);
      if (m === null) continue;
      const [region, account] = [m[1] as string, m[2] as string];
      const key = `${account}/${region}`;
      if (!member_live.has(key)) member_live.set(key, await quiet(() => memberLive(account, region)));
    }
  }
  const principal_arns = state.defend?.on ? await quiet(deps.principals) : null;
  const openings = new Map<string, { address: string; nonce: string }>();
  let openingUnread = false;
  for (const c of state.witness_records?.channels ?? []) {
    if (c.kind !== "email" || deps.channelOpening === undefined) continue;
    const o = await deps.channelOpening(c.channel_id).catch(() => {
      openingUnread = true;
      return null;
    });
    if (o !== null) openings.set(c.channel_id, { address: o.address, nonce: o.nonce });
  }
  // The addresses the hub's topics carry by their own parameters, so no derived subscription duplicates one.
  const hub = deps.stacks.includes("hub") ? await quiet(() => deps.live("hub")) : null;
  // A gate stack that does not exist carries no address; one that could not be read might.
  let gateUnread = false;
  const gate = deps.stacks.includes("gate")
    ? await deps.live("gate").catch(() => {
        gateUnread = true;
        return null;
      })
    : null;
  const fixed = (names: readonly string[]) => names.map((n) => hub?.[n] ?? "").filter((v) => v !== "");
  // Whether wardensec-defend exists and is settled, read only once a Defend reading has ever been on: unread is null.
  const everOn = state.defend !== undefined && (state.defend.on !== null || state.defend.off_by !== null);
  const status = everOn ? deps.stackStatus : undefined;
  const seen = status === undefined ? null : await quiet(async () => ({ status: await status("defend") }));
  const defend_stack = seen === null ? null : seen.status !== null && SETTLED_STATUSES.has(seen.status);
  const webhook_hosts = await effectiveWebhookHosts(state, deps.pushStaged?.get);
  const result = effectiveState(
    state,
    at_ms,
    {
      home_region: deps.homeRegion,
      own_cluster_arn: ownClusterArn(state, deps.clusterArn),
      on_ecs: deps.onEcs === true,
      enabled_regions: enabled,
      channel_openings: openings,
      webhook_hosts,
      fixed_addresses: gateUnread
        ? null
        : {
            alert: [gate?.PagerEmail ?? "", ...(hub?.PagerProtocol === "email" ? fixed(["PagerEndpoint"]) : [])].filter(
              Boolean,
            ),
            notice: fixed(["OwnerEmail", "NoticeEmail"]),
          },
      // What the hub holds now: subscription slots stay where they are, and a sensor no keeper set stays as it is.
      preserve_slots: deps.preserveSlots?.(state) === true,
      hub_live: hub,
      clusters,
      member_live,
      principal_arns,
      defend_stack,
    },
    deps.derivers ?? DERIVERS,
  );
  const recipient = result.refused.find((r) => r.rows.includes("witness.channels"));
  if (recipient !== undefined && hub !== null && !openingUnread && !writerPending(recipient.code))
    await deps.recipientRefusal?.(state, recipient);
  return result;
}

/**
 * Share one read per stack so decisions made from the same snapshot agree even when a read fails.
 */
function readOnce<T>(read: (stack: GateStack) => Promise<T>): (stack: GateStack) => Promise<T> {
  const reads = new Map<GateStack, Promise<T>>();
  return (stack) => {
    let r = reads.get(stack);
    if (r === undefined) {
      r = read(stack);
      reads.set(stack, r);
    }
    return r;
  };
}

/** Whether the install service derives this parameter itself (a deriver or the effective state owns it). */
const deriverOwned = (stack: string, name: string): boolean =>
  (GATE_DRIFT_PARAMS as readonly string[]).includes(`${stack}.${name}`);

/** A record of a value this service does not hold: never a hash, so no live value matches it. */
const NOT_HELD = "not-held";
const RECIPIENT_PARAMS = ["AlertTopicSubscriptions", "NoticeTopicSubscriptions"] as const;

/**
 * The record of what this service last put on one stack, for every parameter this run does not derive (the caller
 * records those). After an executed apply each holds what the plan carried, so its record ends; one read away from its
 * record was moved, so it is marked not held and mutes nothing.
 */
function recordOf(
  last: Readonly<Record<string, string>>,
  live: Readonly<Record<string, string>>,
  derives: ReadonlySet<string>,
  executed: boolean,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, was] of Object.entries(last)) {
    if (derives.has(name)) out[name] = was;
    else if (executed) continue;
    else {
      const value = live[name];
      out[name] = value !== undefined && paramSha256(value) === was ? was : NOT_HELD;
    }
  }
  return out;
}

type JournalDraft = Omit<ReconcileJournal, "records"> & { readonly proposals: readonly RowProposals[] };
type PublishedJournal = Omit<ReconcileJournal, "records"> & { readonly records: readonly PublishedJournalRow[] };

/** One run under lease `seq`: its observations and proposed approval rows. */
async function runOnce(deps: ReconcileDeps, seq: number): Promise<JournalDraft> {
  const at_ms = deps.now();
  const last = await lastJournal(deps.store);
  const previousAdoption = last?.adoption ?? last?.adoption_progress ?? last?.last_verified_adoption?.adoption ?? null;
  const lastVerifiedAdoption =
    last?.adoption && ["settled", "delivered", "watching", "rolled_back"].includes(last.adoption.phase)
      ? { at_ms: last.at_ms, adoption: last.adoption }
      : last?.last_verified_adoption;
  const base = { v: 1, seq, at_ms, plans: [], drift: [], written: last?.written ?? {} } as const;
  let eff: EffectiveState;
  const live = readOnce(deps.live);
  let doors: DoorOutcome | null = null;
  let folded: FoldState;
  let why: string | null = null;
  try {
    const state = await deps.fold();
    folded = state;
    // An in-force removal holds installation, adoption, invite and staged-secret work from this fold.
    // Window closing happens before this run; expiry sweeps and retirement have separate paths.
    if (state.status === "folded" && state.degraded === null) {
      const hold = installationHold(state);
      if (hold !== null)
        return {
          ...base,
          outcome: "degraded",
          proposals: [{ source: "history", rows: last?.records ?? [] }],
          ...(last?.pending_attempts === undefined ? {} : { pending_attempts: last.pending_attempts }),
          refusals: [hold],
          ...(lastVerifiedAdoption === undefined ? {} : { last_verified_adoption: lastVerifiedAdoption }),
          ...(last?.adoption_progress === undefined ? {} : { adoption_progress: last.adoption_progress }),
        };
    }
    if (deps.door !== undefined) {
      const door = deps.door;
      doors = await reconcileDoors(state, door).catch(() => null);
    }
    if (state.degraded !== null || state.status !== "folded") {
      why = deps.degraded?.(state) ?? null;
      throw new Error("degraded");
    }
    eff = await readEffective({ ...deps, live }, state, at_ms);
    if (deps.extraParams !== undefined) {
      eff = { ...eff, params: [...eff.params, ...(await deps.extraParams(state, live))] };
    }
    deps.derived?.(state, eff);
  } catch {
    const detail = `the install service could not fold the ledger${why === null ? "" : ` (${why})`}, so it applied nothing`;
    return {
      ...base,
      outcome: "degraded",
      proposals: [{ source: "history", rows: last?.records.filter(isParameterRefusal) ?? [] }],
      refusals: [{ code: "GATE_FOLD_DEGRADED", detail }, ...(doors?.refusals ?? [])],
      ...(doors === null ? {} : { doors: doors.rows }),
      ...(lastVerifiedAdoption === undefined ? {} : { last_verified_adoption: lastVerifiedAdoption }),
      ...(last?.adoption_progress === undefined ? {} : { adoption_progress: last.adoption_progress }),
    };
  }

  const observedRefusal = async (
    sha: string,
    refusal: GateCode,
    reapproval: boolean,
    origin: typeof gateDecision | null,
  ): Promise<JournalRecord | null> => {
    const proof = refusal === "GATE_CHANGE_SET_FAILED" ? await deps.verifiedFailure?.(sha).catch(() => null) : origin;
    if (refusal === "GATE_CHANGE_SET_FAILED" && !verifiesTerminalFailure(proof === gateDecision ? null : proof, sha)) {
      attempts.set(sha, { record_sha256: sha });
      causes.push({
        code: "GATE_EXECUTE_PENDING",
        detail: "Waiting to verify the failed operation and its approval closure.",
      });
      return null;
    }
    const stored = await refuseRecord(deps.store, sha, refusal, reapproval, proof);
    return stored.outcome === "refused" ? stored : null;
  };
  const priorRows = new Map<string, JournalRecord>();
  for (const row of eff.rows) {
    if (row.source !== "signed" || row.record_sha256 === null || priorRows.has(row.record_sha256)) continue;
    const prior = await recordDecision(deps.store, row.record_sha256);
    if (prior) priorRows.set(row.record_sha256, prior);
  }
  const scope = eff.rows.find((r) => r.key === "scope.accounts" && r.source === "signed")?.record_sha256 ?? null;
  const scopeRefused = scope !== null && priorRows.get(scope)?.outcome === "refused";
  const defendSha = defendDecisionSha(folded);
  const defendPrior = defendSha === null ? null : await recordDecision(deps.store, defendSha);
  eff = {
    ...eff,
    params: eff.params.filter((p) => {
      const refused =
        (p.stack === "hub" && p.name === "DefendEnabled" && defendPrior?.outcome === "refused") ||
        p.rows.some((key) =>
          eff.rows.some(
            (r) => r.key === key && r.record_sha256 !== null && priorRows.get(r.record_sha256)?.outcome === "refused",
          ),
        );
      if (refused) deps.holdRefusedParam?.(folded, p);
      return !refused;
    }),
  };
  const written: Record<string, Record<string, string>> = Object.fromEntries(
    Object.entries(last?.written ?? {}).map(([s, v]) => [s, { ...v }]),
  );
  const plans: JournalPlan[] = [];
  const drift: string[] = [];
  const seals: string[] = [];
  // Why a deriver or a stack plan was refused, journalled and told: a parameter nobody can read, or a plan
  // CloudFormation or the gate refused, is otherwise a code with no cause.
  const recipientRef = deps.recipientRecord?.(folded);
  const attempts = new Map<string, { record_sha256: string; retry_nonce?: string }>();
  const causes: { code: GateCode; detail: string }[] = eff.refused.map((r) => ({
    code: r.code,
    detail:
      r.rows.includes("witness.channels") && recipientRef && writerPending(r.code)
        ? `${r.detail} Signed record ${recipientRef}.`
        : r.detail,
  }));
  // First, so the cap on a run's causes never cuts it.
  const returnHold = deps.returnHold?.() ?? null;
  if (returnHold !== null) causes.unshift(returnHold);
  const pagerTests = deps.readPagerTests === undefined ? [] : await deps.readPagerTests(folded).catch(() => []);
  const said = (stack: string, refusals: readonly { code: GateCode; detail?: string }[]) => {
    for (const r of refusals)
      causes.push({ code: r.code, detail: `${stack} plan: ${r.detail ?? r.code}`.slice(0, 1024) });
  };
  const outcomes = new Map<string, StackOutcome>();
  const byStack = new Map<string, EffectiveParam[]>();
  for (const p of eff.params) byStack.set(p.stack, [...(byStack.get(p.stack) ?? []), p]);

  let hubSigned = signedState(folded.install_records.params, "hub");
  for (const stack of deps.stacks) {
    const derived = byStack.get(stack);
    const wanted = derived ?? [];
    const derives = new Set(wanted.map((p) => p.name));
    let baseline: SignedBaseline = { params: folded.install_records.params, settling: null };
    let carried: ReturnType<typeof signedState>;
    let read: Readonly<Record<string, string>> | null;
    try {
      baseline = (await deps.signedBaseline?.(folded, stack)) ?? baseline;
      // a stack no signed setting derives a value for is still compared with the signed state it carries.
      carried = signedState(baseline.params, stack, folded.genesis?.commitment ?? null);
      if (derived === undefined && carried.size === 0) continue;
      if (stack === "hub") hubSigned = carried;
      read = await live(stack);
    } catch {
      // A stack this run could not read is told as not read, never as a stack with no drift: nothing on it is judged,
      // planned or recorded, and the next run that reads it does all three.
      causes.push({ code: "GATE_PARAM_NOT_READ", detail: `${stack}${UNREAD_DETAIL}` });
      outcomes.set(stack, { ok: false, refusal: "GATE_PARAM_NOT_READ" });
      continue;
    }
    if (read === null) {
      // No stack, nothing to drive: the install creates stacks, the bell only moves them. The org stack is the one
      // exception a record can see: in an organisation it lives in the management account, which the hub's gate never
      // reaches, so a record deriving its parameters is not applied here and says whose act it is.
      if (stack === "hubGlobal" && wanted.some((p) => p.name === "ReconHubRegion" && p.value !== "")) {
        causes.push({
          code: "GATE_OP_UNAVAILABLE",
          detail:
            "The global watchers stack from setup A07 is missing. The global management-read route could not be applied.",
        });
        outcomes.set(stack, { ok: false, refusal: "GATE_OP_UNAVAILABLE" });
      } else {
        outcomes.set(
          stack,
          stack === "org" ? { ok: false, refusal: "GATE_ORG_ADMIN_ACT" } : { ok: true, refusal: null },
        );
      }
      continue;
    }
    if (baseline.settling !== null)
      causes.push({ code: "GATE_EXECUTE_PENDING", detail: `${stack}${UPDATE_UNCONFIRMED}` });
    const now = read;
    let outcome: StackOutcome;
    let executed = false;
    // The live values when the stack's apply executed nothing; null when it executed or was not needed.
    let held: Readonly<Record<string, string>> | null = null;
    try {
      const before = written[stack] ?? {};
      const differs = wanted.filter((p) => now[p.name] === undefined || now[p.name] !== p.value);
      for (const p of differs) {
        const value = now[p.name];
        const was = before[p.name];
        if (value !== undefined && was !== undefined && paramSha256(value) !== was) drift.push(`${stack}.${p.name}`);
      }
      // A carried parameter whose live value is not the signed one is drift, and the plan sets it back; a genesis seal
      // is GATE_SEAL_DRIFT and is never planned. No record ever keeps a name out of the plan.
      // A signed release update that was sent and not confirmed yet may have set its own value already.
      const drifted = carriedDrift(carried, now, stack, derives).filter(
        (name) => baseline.settling?.[name] !== now[name],
      );
      // The record only chooses the words: on a parameter this service derives, a live value equal to its own last write
      // is its own work, so the set-back is not told as a change outside Warden. A stale or forged record can at most
      // silence one set-back that still happens. carriedDrift already skips the names this run derives.
      const ownWork = (name: string) => {
        const value = now[name];
        const was = before[name];
        return deriverOwned(stack, name) && value !== undefined && was !== undefined && paramSha256(value) === was;
      };
      // A signed change that the applier has not carried out yet leaves the value from before it, by hash as the record
      // names it. That is the change waiting, not a change outside Warden. Once the applier has applied it, the earlier
      // value is drift again.
      const waits = async (name: string) => {
        const value = now[name];
        const by = baseline.params.find((p) => p.stack === stack && p.name === name)?.by ?? null;
        return (
          by !== null &&
          value !== undefined &&
          deps.parameterStartingHash?.(folded, stack, name, by) === paramSha256(value) &&
          (await deps.parameterWaiting?.(by, stack).catch(() => false)) === true
        );
      };
      for (const name of drifted) if (!ownWork(name) && !(await waits(name))) drift.push(`${stack}.${name}`);
      for (const name of sealDrift(carried, now, stack)) seals.push(`${stack}.${name}`);
      if (differs.length === 0 && drifted.length === 0) outcome = { ok: true, refusal: null };
      else {
        const keeper_params = Object.fromEntries(wanted.map((p) => [p.name, p.value]));
        const signed = Object.fromEntries(wanted.map((p) => [p.name, paramSha256(p.value)]));
        const planned = await deps.plan({ stack, keeper_params, signed });
        if (!planned.ok) {
          said(stack, planned.refusals);
          plans.push({ stack, plan_sha256: null, executed: false, refusals: planned.refusals.map((r) => r.code) });
          outcome = { ok: false, refusal: firstCode(planned) };
        } else if (planned.plan.refusals.length > 0) {
          const codes = planned.plan.refusals.map((r) => r.code);
          said(stack, planned.plan.refusals);
          plans.push({ stack, plan_sha256: planned.plan.plan_sha256, executed: false, refusals: codes });
          outcome = { ok: false, refusal: firstCode(planned.plan) };
        } else {
          const applied = await deps.apply(planned.plan.plan_sha256);
          if (!applied.ok) said(stack, applied.refusals);
          else if (!applied.executed) held = now;
          executed = applied.ok && applied.executed;
          plans.push({
            stack,
            plan_sha256: planned.plan.plan_sha256,
            executed,
            refusals: applied.ok ? [] : applied.refusals.map((r) => r.code),
          });
          outcome = applied.ok ? { ok: true, refusal: null } : { ok: false, refusal: firstCode(applied) };
        }
      }
    } catch {
      said(stack, [{ code: "GATE_EXECUTE_PENDING", detail: "Waiting for the stack operation to answer." }]);
      plans.push({ stack, plan_sha256: null, executed: false, refusals: ["GATE_EXECUTE_PENDING"] });
      outcome = { ok: false, refusal: "GATE_EXECUTE_PENDING" };
    }
    outcomes.set(stack, outcome);
    const record = recordOf(written[stack] ?? {}, now, derives, executed);
    // What this service wrote is what the stack holds after its apply. A change set CloudFormation found nothing to
    // change in (a parameter whose only use is a condition that stays as it was) is not executed, so the stack keeps
    // its live values: recording the planned value there would make the next run call the unchanged stack drift.
    if (outcome.ok) for (const p of wanted) record[p.name] = paramSha256(held?.[p.name] ?? p.value);
    if (stack === "hub" && deps.preserveSlots?.(folded) === true) {
      for (const name of RECIPIENT_PARAMS) {
        const prior = written.hub?.[name];
        if (prior === undefined) {
          delete record[name];
        } else {
          record[name] = prior;
          if (now[name] !== undefined && paramSha256(now[name]) !== prior) drift.push(`hub.${name}`);
        }
      }
    }
    if (Object.keys(record).length === 0) delete written[stack];
    else written[stack] = record;
  }

  // Defend's member targets: every instance gets its value explicitly; none is ever removed.
  let defendOutcome: StackOutcome | null = null;
  const memberFences: NonNullable<ReconcileJournal["member_fences"]>[number][] = [];
  /** The member accounts whose instances may run a session cutoff; null while their state is not known. */
  let membersOn: readonly string[] | null = null;
  const memberActor = deps.memberApproval?.() ?? (scope !== null && !scopeRefused ? scope : defendSha);
  const scopeDrivingMembers = scope !== null && !scopeRefused && memberActor === scope;
  if (
    eff.defend_targets !== null &&
    (!scopeRefused || folded.defend?.on === null) &&
    defendPrior?.outcome !== "refused"
  ) {
    const port = deps.memberDefend;
    if (port === undefined) defendOutcome = { ok: false, refusal: "GATE_OP_UNAVAILABLE" };
    else {
      try {
        const actor = memberActor;
        const earlier = actor && port.earlier ? await port.earlier(actor) : true;
        const live = earlier === true ? await port.live() : null;
        if (earlier !== true || live === "pending") {
          const refusal =
            earlier === false
              ? "GATE_CHANGE_SET_FAILED"
              : typeof earlier === "string" && earlier !== "pending"
                ? earlier
                : "GATE_DEPLOY_NOT_SETTLED";
          defendOutcome = { ok: false, refusal };
          plans.push({ stack: "member-defend", plan_sha256: null, executed: false, refusals: [refusal] });
          if (actor && earlier === "GATE_ATTEMPT_UNKNOWN") attempts.set(actor, { record_sha256: actor });
        } else {
          const instances = live ?? new Map<string, string>();
          const hub = folded.install?.hub_account_id;
          // Off in every Region, or no instance at all, runs no cutoff; anything else is held to the signed values.
          membersOn = eff.defend_targets.filter((a) => a !== hub && (instances.get(a) ?? "no") !== "no");
          const wanted = defendInstances(eff.defend_targets, [...instances.keys()]).filter((i) => {
            const observed = instances.get(i.account);
            if (typeof observed === "object") {
              memberFences.push({ account: i.account, policy: "administrator_required" });
              said("member-defend", [
                {
                  code: "GATE_OP_UNAVAILABLE",
                  detail: `Account ${i.account} has an ${observed.status} stack instance in ${observed.region}. Its administrator must verify the member stack. Warden could not confirm that Defend is ${i.enabled === "no" ? "off" : "on"}.`,
                },
              ]);
              return false;
            }
            if (port.fenceReady === undefined) return true;
            if (i.account === hub) return false;
            if (i.enabled === "no") return true;
            const ready = instances.has(i.account) && port.fenceReady(i.account);
            memberFences.push({ account: i.account, policy: ready ? "enrolled" : "administrator_required" });
            if (!ready)
              said("member-defend", [
                {
                  code: "GATE_OP_UNAVAILABLE",
                  detail: `Account ${i.account} needs its administrator to run bash enroll-member-defend.sh enroll HUB_PROFILE MEMBER_PROFILE HOME_REGION to add Warden's deny policy.`,
                },
              ]);
            return ready;
          });
          const changed = live === null ? [] : wanted.filter((i) => instances.get(i.account) !== i.enabled);
          const update = changed.length === 0 ? true : await port.update(wanted, actor);
          const executed = changed.length > 0 && update === true;
          if (
            update === true &&
            actor !== null &&
            verifiesApproval((await deps.verifiedOutcome?.(actor)) ?? null, actor)
          )
            for (const [index, member] of memberFences.entries())
              if (member.policy === "enrolled") memberFences[index] = { ...member, policy: "available" };
          defendOutcome =
            update === true
              ? { ok: true, refusal: null }
              : {
                  ok: false,
                  refusal:
                    update === "pending"
                      ? "GATE_DEPLOY_NOT_SETTLED"
                      : update === false
                        ? "GATE_CHANGE_SET_FAILED"
                        : update,
                };
          if (changed.length > 0)
            plans.push({
              stack: "member-defend",
              plan_sha256: null,
              executed,
              refusals: defendOutcome.refusal === null ? [] : [defendOutcome.refusal],
            });
        }
      } catch {
        plans.push({
          stack: "member-defend",
          plan_sha256: null,
          executed: false,
          refusals: ["GATE_EXECUTE_PENDING"],
        });
        defendOutcome = { ok: false, refusal: "GATE_EXECUTE_PENDING" };
      }
    }
  }

  // Defend after a signed defend.enable (or off after a defend.disable), after the stacks the bell drives.
  const derivedDefend = eff.defend_deploy;
  // genesis's choice, effective by the A17 readback, is applied under the genesis hash.
  const defendRecordSha =
    derivedDefend !== null && !("refusal" in derivedDefend) ? derivedDefend.record_sha256 : defendSha;
  // Defend that this record already turned on stays on: what changed since is told, and holds nobody's new work back.
  const activation =
    derivedDefend === null ||
    defendRecordSha === null ||
    defendPrior?.outcome === "refused" ||
    (!("refusal" in derivedDefend) && derivedDefend.enabled !== "yes") ||
    ("refusal" in derivedDefend && derivedDefend.unresolved === undefined && derivedDefend.oversized !== true)
      ? false
      : await deps.defendActivated?.(defendRecordSha).catch(() => false);
  const defendStands = activation === true || defendPrior?.outcome === "applied";
  // Told beside the deployment's state, never as a refusal: a run with nothing else to say stays clean.
  const defendNotices: string[] = [];
  const notice = (text: string) => {
    defendNotices.push(text.replace(/[\p{Cc}\p{Cf}]/gu, " ").slice(0, MAX_DEFEND_DETAIL));
  };
  const dd =
    defendStands && derivedDefend !== null && "refusal" in derivedDefend && derivedDefend.standing !== undefined
      ? derivedDefend.standing
      : derivedDefend;
  let defendRecord: JournalRecord | null = null;
  let deploymentPending = false;
  let deployIssue = dd !== null && "refusal" in dd ? { code: dd.refusal, detail: dd.detail } : undefined;
  const confirm: ConfirmRow[] = [];
  const pager: ConfirmRow[] = [];
  if (dd !== null && defendRecordSha !== null) {
    if (deps.onEcs === true && "refusal" in dd) said("defend", [{ code: dd.refusal, detail: dd.detail }]);
    const prior = defendPrior;
    if (prior?.outcome === "refused") defendRecord = prior;
    else if ("refusal" in dd && dd.oversized === true && defendStands) {
      // A write-once refusal of the enable would outlive the list that caused it. This run says it, and stores nothing.
      deployIssue = { code: dd.refusal, detail: `${dd.detail} ${PROTECTED_LIST_REMEDY}` };
      if (deps.onEcs !== true) said("defend", [deployIssue]);
      defendRecord = prior;
    } else {
      const refusal =
        "refusal" in dd
          ? dd.refusal
          : activation === "pending"
            ? "GATE_EXECUTE_PENDING"
            : deps.defendDeploy === undefined
              ? "GATE_OP_UNAVAILABLE"
              : await driveDefend(
                  deps,
                  deps.defendDeploy,
                  activation === true,
                  dd,
                  plans,
                  confirm,
                  pager,
                  defendStands ? { tell: notice, declines: defendPrior?.outcome === "applied" } : null,
                  (issue) => {
                    deployIssue = issue;
                  },
                );
      const memberFailure = scopeDrivingMembers ? null : (defendOutcome?.refusal ?? null);
      const failed = refusal ?? memberFailure;
      deploymentPending = failed !== null && (writerPending(failed) || failed === "GATE_PARAM_NOT_READ");
      if (failed === "GATE_ATTEMPT_UNKNOWN") attempts.set(defendRecordSha, { record_sha256: defendRecordSha });
      if (failed !== null && (writerPending(failed) || failed === "GATE_PARAM_NOT_READ"))
        said("defend", [
          {
            code: failed,
            detail:
              failed === "GATE_ATTEMPT_UNKNOWN"
                ? UNKNOWN_ATTEMPT
                : failed === "GATE_ATTEMPT_UNRECORDED"
                  ? ATTEMPT_WRITE_FAILED
                  : "Waiting for the signed Defend change to be verified.",
          },
        ]);
      defendRecord =
        failed === null
          ? await finishRecord(deps.store, { record_sha256: defendRecordSha, outcome: "applied" })
          : writerPending(failed) || failed === "GATE_PARAM_NOT_READ"
            ? null
            : await observedRefusal(defendRecordSha, failed, false, gateDecision);
    }
  }
  if (defendStands && dd !== null && !("refusal" in dd)) {
    const hub = folded.install?.hub_account_id;
    const members = membersOn ?? (eff.defend_targets ?? []).filter((a) => a !== hub);
    // Not read, not settled or not looked at: no account is confirmed, whatever an earlier reading held.
    const read = membersOn === null ? () => [] : deps.memberDefend?.protections;
    for (const accounts of membersBehind(dd, members, read))
      notice(memberProtectionNotice(accounts, membersOn !== null));
  }
  // Last: these stand for as long as the identity is signed, and must not push out what is new.
  if (derivedDefend !== null && "refusal" in derivedDefend && dd !== derivedDefend)
    for (const id of derivedDefend.unresolved ?? []) notice(unresolvedNotice(id));
  if ((await deps.reviewIdentities?.(folded)) === false)
    causes.push({ code: "GATE_PARAM_NOT_READ", detail: REVIEW_IDENTITIES_UNREAD });

  const webhook = eff.params.find((p) => p.stack === "hub" && p.name === "WebhookHosts");
  const tracksWebhooks =
    folded.secret_records?.stages.some((s) => s.secret === "notify_address") ||
    (folded.genesis?.egress?.length ?? 0) > 0;
  const hosts = webhook && outcomes.get("hub")?.ok ? webhook.value : undefined;
  if (deps.onEcs && (tracksWebhooks || deps.ecsEgressHub)) {
    // The immutable task pins stable routes. Keep revocable grants together under the existing
    // write-once prefix. An unproved or removed destination is absent from the newest decision.
    const expected = (name: string) => byStack.get("hub")?.find((p) => p.name === name)?.value;
    const signed = hubSigned;
    const bucket = signed.get("FlowLogBucket")?.value_sha256;
    const sensor = expected("FlowLogsSensor");
    const query =
      bucket &&
      bucket !== paramSha256("") &&
      (sensor === "on" ||
        (sensor === undefined &&
          !folded.policy_changes["sensors.flowlogs"]?.length &&
          signed.get("FlowLogsSensor")?.value_sha256 === paramSha256("on")));
    const hub = outcomes.get("hub")?.ok && (hosts || query) ? await deps.ecsEgressHub?.().catch(() => null) : null;
    const webhooks = hosts && hub?.params.WebhookHosts === hosts && hub.outputs.WebhookHosts === hosts ? hosts : "";
    const regions = expected("ProxiedRegions");
    const athena =
      query &&
      hub?.params.FlowLogBucket &&
      paramSha256(hub.params.FlowLogBucket) === bucket &&
      hub.params.FlowLogsSensor === "on" &&
      hub.outputs.FlowLogsEnabled === "on" &&
      regions &&
      regions === hub.params.ProxiedRegions &&
      regions === hub.outputs.ProxiedRegions
        ? regions
        : "";
    try {
      const key = sequenceKey(ECS_WEBHOOK_PREFIX, seq);
      const bytes = Buffer.from(JSON.stringify(athena ? { v: 1, webhooks, athena } : webhooks));
      const prior = await newest(deps.store, ECS_WEBHOOK_PREFIX);
      const held = prior && (await deps.store.get(sequenceKey(ECS_WEBHOOK_PREFIX, prior.k)));
      if (prior ? !held || !bytes.equals(held) : tracksWebhooks || webhooks || athena) {
        if ((await deps.store.putIfAbsent(key, bytes)) !== "put") throw new Error("conflicting projection");
      }
      if ((hosts && !webhooks) || (query && !athena)) throw new Error("hub readback");
    } catch {
      causes.push({
        code: "GATE_PARAM_NOT_READ",
        detail: "The ECS proxy's approved destinations could not be confirmed.",
      });
    }
  }

  // the adopted release, after the stacks the bell drives (Adopt's own stack plans are its port's).
  let adopted: AdoptionOutcome | null = null;
  if (deps.adopt !== undefined) {
    try {
      adopted = await deps.adopt(
        {
          adoptions: folded.install_records.adoptions,
          params: folded.install_records.params,
          now_ms: at_ms,
          last: previousAdoption,
          ...(hosts === undefined ? {} : { webhookHosts: hosts }),
        },
        seq,
      );
    } catch {
      plans.push({
        stack: deps.onEcs ? "runtime" : "chart",
        plan_sha256: null,
        executed: false,
        refusals: [deps.onEcs ? "GATE_CHANGE_SET_FAILED" : "GATE_KUBE_REFUSED"],
      });
    }
    for (const p of adopted?.plans ?? []) {
      plans.push({
        stack: p.runtime_plan_sha256 === undefined ? "chart" : "runtime",
        plan_sha256: p.runtime_plan_sha256 ?? p.kube_plan_sha256,
        executed: p.executed,
        refusals: p.refusals,
      });
    }
  }
  let adoption = adopted?.adoption ?? null;

  const adoptionRows = new Map<string, JournalRecord>();
  for (const record of [...(adopted?.floors ?? []), ...(adopted?.record ? [adopted.record] : [])]) {
    const sha = record.record_sha256;
    if (adoptionRows.has(sha)) continue;
    const prior = await recordDecision(deps.store, sha);
    if (prior) adoptionRows.set(sha, prior);
    else {
      const decision = adoptionDecision(record);
      if (decision.record)
        adoptionRows.set(
          sha,
          await finishRecord(deps.store, decision.record, "proof" in record ? gateDecision : record.decidedBy),
        );
      if (decision.issue) causes.push(decision.issue);
      if ("refusal" in record && record.refusal === "GATE_ATTEMPT_UNKNOWN") attempts.set(sha, { record_sha256: sha });
    }
  }
  const adoptRecord = adopted?.record;
  if (adoptRecord) {
    const sha = adoptRecord.record_sha256;
    const adoptionRow = adoptionRows.get(sha);
    if ("proof" in adoptRecord && adoption?.record_sha256 === sha) {
      if (adoptionRow?.outcome === "refused")
        adoption = { ...adoption, phase: "held", code: adoptionRow.refusal ?? "GATE_CODE_MISMATCH" };
      else if (adoptRecord.proof.kind === "proven" && adoptionRow?.outcome === "applied") {
        if (adoption.phase !== "rolled_back") adoption = { ...adoption, phase: "settled", code: null };
      } else adoption = { ...adoption, code: "GATE_ADOPT_HEALTH_UNPROVEN" };
    }
  }

  if (adoption?.code === "GATE_ATTEMPT_UNKNOWN" && adoption.record_sha256)
    attempts.set(adoption.record_sha256, { record_sha256: adoption.record_sha256 });
  // the push step's staged values, from the same fold. A record is applied once its proved value is written.
  const unknown = (sha: string) => attempts.set(sha, { record_sha256: sha });
  const staged = await pushStagedRecords(folded, deps.store, deps.pushStaged, causes, unknown);
  for (const row of doors?.rows ?? [])
    if (row.state === "attempt_unknown" && row.record_sha256) unknown(row.record_sha256);

  const freshReadback = (stack: GateStack) =>
    deps.parameterReadback?.(stack).catch(() => undefined) ?? Promise.resolve(undefined);
  const readback = readOnce(freshReadback);
  async function parameterResult(
    stack: GateStack,
    name: string,
    expected: string,
    allowAbsent = false,
    read = readback,
  ): Promise<GateCode | "waiting" | null> {
    const refusal = outcomes.get(stack)?.refusal;
    const live = await read(stack);
    if (live === null && allowAbsent) return refusal ?? null;
    if (live == null) return refusal ?? "GATE_EXECUTE_PENDING";
    if (live.status.endsWith("_IN_PROGRESS")) {
      const value = live.params[name];
      if (value !== undefined && paramSha256(value) === expected) return "waiting";
      return refusal ?? "GATE_STACK_IN_PROGRESS";
    }
    if (!SETTLED_STATUSES.has(live.status)) return refusal ?? "GATE_CHANGE_SET_FAILED";
    const value = live.params[name];
    if (value === undefined) return refusal ?? "GATE_PARAM_NOT_READ";
    return paramSha256(value) === expected ? null : (refusal ?? "GATE_CHANGE_SET_FAILED");
  }

  // A record is applied when every parameter derived from each of its rows stands at its effective value on every
  // stack that exists; a row no deriver reads cannot be applied by this gate, and says so.
  const underived = new Set(eff.underived);
  const result = new Map<string, JournalRecord>();
  for (const row of eff.rows) {
    if (row.record_sha256 === null) continue;
    if (
      row.source === "default" &&
      folded.decisions.some((d) => d.kind === "release.adopt" && d.body_sha256 === row.record_sha256)
    )
      continue;
    const prior = priorRows.get(row.record_sha256);
    if (prior && (row.key !== "scope.accounts" || prior.outcome === "refused")) {
      result.set(row.record_sha256, prior);
      continue;
    }
    let refusal: GateCode | null = null;
    const failed = eff.refused.find((r) => r.rows.includes(row.key));
    if (underived.has(row.key)) refusal = "GATE_OP_UNAVAILABLE";
    else if (failed !== undefined) refusal = failed.code;
    else if (row.key === "scope.accounts" && defendOutcome !== null && !defendOutcome.ok)
      refusal = defendOutcome.refusal ?? "GATE_CHANGE_SET_FAILED";
    else if (
      row.key === "scope.accounts" &&
      scopeDrivingMembers &&
      defendOutcome === null &&
      prior?.outcome === "applied"
    )
      refusal = "GATE_EXECUTE_PENDING";
    else
      for (const p of eff.params) {
        if (!p.rows.includes(row.key)) continue;
        const op =
          p.stack !== "member" && row.source === "signed" && row.record_sha256 !== folded.install?.genesis_hash
            ? await deps.parameterExecution?.(row.record_sha256, p.stack)
            : null;
        if (op === "applied" && p.stack !== "member") {
          const checked = await parameterResult(p.stack, p.name, paramSha256(p.value));
          if (checked !== null) refusal ??= checked === "waiting" ? "GATE_EXECUTE_PENDING" : checked;
          continue;
        }
        if (op && typeof op === "object") {
          unknown(row.record_sha256);
          refusal = "GATE_ATTEMPT_UNKNOWN";
        } else if (op === "failed") refusal = "GATE_CHANGE_SET_FAILED";
        else if (op === "pending") refusal ??= "GATE_EXECUTE_PENDING";
        const o = outcomes.get(p.stack);
        if (o === undefined) refusal ??= "GATE_OP_UNAVAILABLE";
        else if (!o.ok) refusal ??= o.refusal ?? "GATE_CHANGE_SET_FAILED";
      }
    if (result.get(row.record_sha256)?.outcome === "refused") continue;
    result.set(
      row.record_sha256,
      refusal === null
        ? { record_sha256: row.record_sha256, outcome: "applied" }
        : { record_sha256: row.record_sha256, outcome: "refused", authority: "gate", refusal },
    );
  }
  for (const [sha, row] of result) {
    if (!eff.rows.some((r) => r.source === "signed" && r.record_sha256 === sha)) continue;
    if (row.refusal === "GATE_ORG_ADMIN_ACT") continue;
    if (row.refusal === "GATE_PARAM_NOT_READ" || (row.refusal !== undefined && writerPending(row.refusal)))
      result.delete(sha);
    else {
      const saved =
        priorRows.get(sha)?.outcome === "refused"
          ? priorRows.get(sha)
          : row.refusal === undefined
            ? await finishRecord(deps.store, row)
            : await observedRefusal(sha, row.refusal, false, gateDecision);
      if (saved) result.set(sha, saved);
      else result.delete(sha);
    }
  }
  if (defendRecord !== null) result.set(defendRecord.record_sha256, defendRecord);
  for (const r of await baseAdminRecords(deps, folded)) {
    if (result.get(r.record_sha256)?.outcome !== "refused") result.set(r.record_sha256, r);
  }
  async function recordFailedStack(sha: string) {
    try {
      const saved = await observedRefusal(sha, "GATE_CHANGE_SET_FAILED", true, null);
      if (saved) result.set(sha, saved);
      else result.delete(sha);
    } catch {
      result.delete(sha);
      causes.push({ code: "GATE_EXECUTE_PENDING", detail: "Waiting to record CloudFormation's execution outcome." });
    }
  }
  const recipient = deps.recipientRecord?.(folded) ?? null;
  if (recipient !== null) {
    const prior = await recordDecision(deps.store, recipient);
    if (prior?.outcome === "refused") result.set(recipient, prior);
    if (prior?.outcome !== "refused") {
      const slots = byStack.get("hub")?.filter((p) => RECIPIENT_PARAMS.some((name) => name === p.name)) ?? [];
      const operation = await deps.parameterExecution?.(recipient, "hub");
      const waiting = deps.recipientWait?.(recipient);
      if (waiting) causes.push(waiting);
      if (operation && typeof operation === "object") attempts.set(recipient, { record_sha256: recipient });
      if (operation === "failed") await recordFailedStack(recipient);
      if (
        (operation == null || operation === "applied") &&
        slots.length === 2 &&
        (await Promise.all(slots.map((p) => parameterResult("hub", p.name, paramSha256(p.value))))).every(
          (r) => r === null,
        )
      ) {
        if (operation === "applied") {
          const recorded = written.hub ?? {};
          written.hub = recorded;
          for (const p of slots) recorded[p.name] = paramSha256(p.value);
        }
        result.set(recipient, await finishRecord(deps.store, { record_sha256: recipient, outcome: "applied" }));
      }
    }
  }
  const waiting = new Set<string>();
  for (const p of folded.install_records.params) {
    const by = p.by;
    if (by === null || p.stack === "base" || p.until_ms !== null || TIME_BOXED_PARAMS.includes(p.name)) continue;
    if (result.get(by)?.outcome === "refused") continue;
    const recorded = await recordDecision(deps.store, by);
    if (recorded?.outcome === "refused") {
      result.set(by, recorded);
      continue;
    }
    const stack = deps.stacks.find((s) => s === p.stack);
    const operation = stack === undefined ? null : await deps.parameterExecution?.(by, stack);
    if (recorded?.outcome === "applied" && operation !== "applied" && operation !== "failed") {
      waiting.add(by);
      continue;
    }
    if (operation && typeof operation === "object") {
      attempts.set(by, { record_sha256: by, retry_nonce: operation.nonce });
      waiting.add(by);
      continue;
    }
    if (operation === "failed") {
      waiting.add(by);
      await recordFailedStack(by);
      continue;
    }
    const before =
      operation == null && stack !== undefined ? deps.parameterStartingHash?.(folded, stack, p.name, by) : undefined;
    const finish = before === undefined ? null : await observationAttempt(deps.store, by);
    if (typeof finish === "string") {
      waiting.add(by);
      unknown(by);
      continue;
    }
    // Another invocation may have sent the change between the first read and this claim.
    if (finish && stack && (await deps.parameterExecution?.(by, stack)) != null) {
      await finish(null);
      waiting.add(by);
      continue;
    }
    let refusal =
      operation === "pending"
        ? ("waiting" as const)
        : stack === undefined
          ? ("GATE_OP_UNAVAILABLE" as const)
          : await parameterResult(stack, p.name, p.value_sha256, false, finish ? freshReadback : readback);
    if (refusal === null && before !== undefined && p.value_sha256 !== before) refusal = "GATE_PLAN_STALE";
    if (refusal === null && stack === "hub" && p.name === "ReconEnabled") {
      const global = byStack.get("hubGlobal")?.find((p) => p.name === "ReconHubRegion");
      refusal = await parameterResult(
        "hubGlobal",
        "ReconHubRegion",
        paramSha256(global?.value ?? ""),
        global === undefined,
      );
    }
    if (refusal === "waiting" || refusal === "GATE_PARAM_NOT_READ" || (refusal !== null && writerPending(refusal)))
      waiting.add(by);
    else if (refusal === null) result.set(by, { record_sha256: by, outcome: "applied" });
    else {
      const saved = await observedRefusal(by, refusal, true, gateDecision);
      if (saved) result.set(by, saved);
      else waiting.add(by);
    }
    if (finish) await finish(null);
  }
  for (const p of folded.install_records.params) {
    if (p.by === null) continue;
    const row = result.get(p.by);
    if (waiting.has(p.by) && row?.outcome === "applied") result.delete(p.by);
    else if (row?.outcome === "applied") result.set(p.by, await finishRecord(deps.store, row));
  }
  const baseIds = new Set(folded.install_records.params.filter((param) => param.stack === "base").map(({ by }) => by));
  const parameterIds = new Set(folded.install_records.params.map(({ by }) => by));
  const sourceOf = (sha: string): RowProposals["source"] => {
    if (sha === recipient) return "recipient-changes";
    if (sha === defendRecordSha)
      return dd !== null && !("refusal" in dd) && dd.enabled === "no" ? "defend-disable" : "defend-enable";
    if (sha === scope) return "member-reconciliation";
    if (baseIds.has(sha)) return "administrator";
    return parameterIds.has(sha) ? "signed-parameters" : "derived-parameters";
  };
  const proposals: RowProposals[] = [
    ...[...result.values()].map((row) => ({ source: sourceOf(row.record_sha256), rows: [row] })),
    { source: "refusals", rows: deps.currentRefusals?.(folded) ?? [] },
    { source: "history", rows: deps.parameterRefusals?.(folded) ?? [] },
    { source: "history", rows: last?.records.filter(isParameterRefusal) ?? [] },
    { source: "staged-secrets", rows: staged },
    { source: "adoption", rows: [...adoptionRows.values()] },
    { source: "doors", rows: doors?.records ?? [] },
    { source: "pager-tests", rows: pagerTests },
  ];
  const defendFailure =
    defendRecord?.outcome === "refused" ? await deps.defendCreateFailure?.().catch(() => null) : null;
  const reading = await deps.observeDefend?.().catch(() => ({ stacks: "unread" as const, since_ms: null }));
  const confirmed =
    reading?.stacks === "confirmed" &&
    defendRecordSha !== null &&
    verifiesApproval((await deps.verifiedOutcome?.(defendRecordSha)) ?? null, defendRecordSha);
  const observed =
    reading?.stacks === "confirmed" && (deploymentPending || !confirmed)
      ? { stacks: "unread" as const, since_ms: null }
      : reading;
  const previousIssue =
    last?.defend_deployment?.record === defendRecordSha ? last?.defend_deployment?.issue : undefined;
  const issue = defendFailure
    ? { code: "GATE_STACK_FAILED_CREATE" as const, detail: `${defendFailure.stack}: ${defendFailure.reason}` }
    : (deployIssue ??
      (defendRecord?.refusal === undefined
        ? undefined
        : previousIssue?.code === defendRecord.refusal
          ? previousIssue
          : { code: defendRecord.refusal, detail: "The install service refused the signed change." }));
  const reportIssue = issue !== undefined && !writerPending(issue.code);
  const detail = reportIssue
    ? redactString(issue.detail)
        .replace(/[\p{Cc}\p{Cf}]/gu, " ")
        .slice(0, MAX_DEFEND_DETAIL)
    : "";
  const phaseNeedsProof =
    adoption !== null && ["settled", "delivered", "watching", "rolled_back"].includes(adoption.phase);
  const currentProof =
    adopted?.verified === true || (adoptRecord && "proof" in adoptRecord && adoptRecord.proof.kind === "proven");
  const progressOnly = phaseNeedsProof && !currentProof;
  return {
    ...base,
    outcome: "ran",
    ...(observed === undefined
      ? {}
      : {
          defend_deployment: {
            ...observed,
            at_ms: deps.now(),
            record: defendRecordSha,
            ...(reportIssue ? { issue: { code: issue.code, detail } } : {}),
            ...(defendNotices.length === 0 ? {} : { notices: defendNotices.slice(0, MAX_DEFEND_NOTICES) }),
          },
        }),
    ...(defendFailure == null ? {} : { defend_create_failure: defendFailure }),
    ...(adoption === null ? {} : progressOnly ? { adoption_progress: adoption } : { adoption }),
    ...(lastVerifiedAdoption === undefined ? {} : { last_verified_adoption: lastVerifiedAdoption }),
    proposals,
    ...(attempts.size ? { pending_attempts: [...attempts.values()] } : {}),
    plans,
    written,
    drift: [...new Set(drift)].slice(0, MAX_DRIFT),
    refusals: [
      ...seals.map((d) => ({ code: "GATE_SEAL_DRIFT" as const, detail: `${d}${SEAL_DETAIL}` })),
      ...(doors?.refusals ?? []),
      ...causes.slice(0, MAX_DRIFT),
    ],
    ...(eff.steps.length === 0 ? {} : { steps: eff.steps.slice(0, MAX_STEPS) }),
    ...(doors === null ? {} : { doors: doors.rows }),
    ...(deps.signInCallbacks?.() === undefined ? {} : { sign_in_callbacks: deps.signInCallbacks() }),
    ...(memberFences.length === 0 ? {} : { member_fences: memberFences }),
    ...(confirm.length === 0 ? {} : { confirm }),
    ...(pager.length === 0 ? {} : { pager }),
  };
}

/**
 * wardensec-base is the AWS administrator's: no gate role changes it (the gate template's boundary), and the
 * genesis snapshot does not carry it. A signed base value is applied by the administrator's own update, the step
 * Install › Parameters shows; until the live base holds it, its record is refused GATE_BASE_ADMIN_ACT and is never
 * journalled as applied. A base the gate cannot read is GATE_PARAM_NOT_READ. Nothing here plans or writes.
 */
async function baseAdminRecords(deps: ReconcileDeps, state: FoldState): Promise<JournalRecord[]> {
  const signed = state.install_records.params.filter((p) => p.stack === "base" && p.by !== null);
  if (signed.length === 0) return [];
  let live: Record<string, string> | null = null;
  try {
    live = await deps.live("base");
  } catch {
    live = null;
  }
  const out = new Map<string, JournalRecord>();
  for (const p of signed) {
    const by = p.by as string;
    const refusal: GateCode | null =
      live === null
        ? "GATE_PARAM_NOT_READ"
        : paramSha256(live[p.name] ?? "") === p.value_sha256
          ? null
          : "GATE_BASE_ADMIN_ACT";
    if (out.get(by)?.outcome === "refused") continue;
    out.set(
      by,
      refusal === null
        ? { record_sha256: by, outcome: "applied" }
        : { record_sha256: by, outcome: "refused", authority: "gate", refusal },
    );
  }
  return [...out.values()];
}

/**
 * opens and proves each applied stage of the push step's secrets and writes the proved values once. A stage whose
 * opening does not prove is GATE_STAGE_UNPROVED; a failed write refuses every proved one GATE_STAGE_UNWRITTEN; without
 * the port each is GATE_OP_UNAVAILABLE. Nothing here throws, and no value is logged or journalled.
 */
async function pushStagedRecords(
  state: FoldState,
  store: GateStore,
  port: PushStagedPort | undefined,
  causes: { code: GateCode; detail: string }[],
  unknown: (sha: string) => void,
): Promise<JournalRecord[]> {
  const selected = appliedPushStages(state);
  if (!selected) {
    causes.push({ code: "GATE_PARAM_NOT_READ", detail: "The active webhook openings exceed the read limit." });
    return [];
  }
  const due = selected.stages;
  const rows = new Map<string, JournalRecord>();
  const newestKey = selected.key?.by;
  const lastAddress = new Map(due.filter((s) => s.secret === "notify_address").map((s) => [s.fingerprint, s.by]));
  const skipped = new Set<string>();
  let blocked = false;
  for (const stage of due) {
    const prior = await recordDecision(store, stage.by);
    if (port && prior?.outcome !== "refused" && !(await projectWebhookHost(store, port.get, stage).catch(() => false)))
      causes.push({ code: "GATE_PARAM_NOT_READ", detail: "Waiting for the verified webhook host for review." });
    if (prior) rows.set(stage.by, prior);
    else if (
      (stage.secret === "webhook_signing_key" && stage.by !== newestKey) ||
      (stage.secret === "notify_address" && lastAddress.get(stage.fingerprint) !== stage.by)
    ) {
      skipped.add(stage.by);
      if ((await store.get(stageExecutionKey(stage.by))) === null)
        rows.set(stage.by, await refuseRecord(store, stage.by, "GATE_STAGE_SUPERSEDED", false, gateDecision));
      else {
        unknown(stage.by);
        causes.push({ code: "GATE_EXECUTE_PENDING", detail: `${stage.by}: ${UNKNOWN_ATTEMPT}` });
      }
    } else if ((await store.get(stageExecutionKey(stage.by))) !== null) {
      unknown(stage.by);
      causes.push({ code: "GATE_EXECUTE_PENDING", detail: `${stage.by}: ${UNKNOWN_ATTEMPT}` });
      blocked = true;
    } else if (port === undefined)
      rows.set(stage.by, await refuseRecord(store, stage.by, "GATE_OP_UNAVAILABLE", false, gateDecision));
  }
  if (blocked || port === undefined || due.every((s) => rows.has(s.by) || skipped.has(s.by))) return [...rows.values()];
  for (const r of rows.values()) if (r.outcome === "refused") skipped.add(r.record_sha256);
  const plan = await planPushStaged(port.get, state, skipped);
  for (const stage of plan.stages) {
    if (stage.read && !stage.proved && !rows.has(stage.record_sha256)) {
      rows.set(
        stage.record_sha256,
        await refuseRecord(store, stage.record_sha256, "GATE_STAGE_UNPROVED", false, gateDecision),
      );
    }
  }
  if (plan.unread) {
    causes.push({ code: "GATE_PARAM_NOT_READ", detail: "Waiting for the staged value's opening to be readable." });
    return [...rows.values()];
  }
  const ready = plan.stages.filter((s) => s.proved && !rows.has(s.record_sha256));
  if (ready.length === 0) return [...rows.values()];
  for (const stage of ready) {
    const issue = await beginAttempt(store, stageExecutionKey(stage.record_sha256), plan.token);
    if (issue) {
      if (issue === UNKNOWN_ATTEMPT) unknown(stage.record_sha256);
      causes.push({ code: attemptCode(issue), detail: `${stage.record_sha256}: ${issue}` });
      return [...rows.values()];
    }
  }
  const written = await port.put(plan.text, plan.token).catch(() => "pending" as const);
  if (written === "pending") {
    for (const stage of ready) unknown(stage.record_sha256);
    causes.push({ code: "GATE_EXECUTE_PENDING", detail: UNKNOWN_ATTEMPT });
    return [...rows.values()];
  }
  for (const stage of ready) {
    rows.set(
      stage.record_sha256,
      written
        ? await finishRecord(store, { record_sha256: stage.record_sha256, outcome: "applied" })
        : await refuseRecord(store, stage.record_sha256, "GATE_STAGE_UNWRITTEN", false, gateDecision),
    );
  }
  return [...rows.values()];
}

const DEFEND_LABEL: Readonly<Record<DefendStackPlan["kind"], JournalPlan["stack"]>> = {
  defend: "defend",
  "member-defend": "member-defend",
  "defend-cluster": "defend-cluster",
  cluster: "cluster",
};

/** A signed protected identity the hub account's IAM does not hold, named with what to do about it. */
function unresolvedNotice(id: string): string {
  return `Protected identity ${id.slice(0, 120)} is not in this install's AWS account, so no session cutoff names it: not here, and not in a member account that holds it. Defend itself still does not act on it. If it was deleted, remove it under Settings, Defend, Limits. If it is in a member account, leave it.`;
}

const REVIEW_IDENTITIES_UNREAD =
  "The account's IAM roles and users could not be read, so no new review for turning Defend on was published. The next scheduled check reads them again.";

/** The most member accounts one notice names within MAX_DEFEND_DETAIL. */
const MEMBERS_PER_NOTICE = 10;

/**
 * Member accounts, of those given, whose instances do not show the signed protections in every Region, in groups one
 * notice can name. A member instance changes only under an approval that carries its exact values, and `defend.settings`
 * carries none, so this is told and never driven.
 */
function membersBehind(
  dd: DefendDeploy,
  on: readonly string[],
  read: ((account: string) => readonly Readonly<Record<string, string>>[]) | undefined,
): readonly (readonly string[])[] {
  const signed = dd.stacks.find((p) => p.kind === "member-defend")?.params ?? {};
  if (dd.enabled !== "yes" || read === undefined || signed.ProtectedPrincipals === undefined) return [];
  const list = (v: string | undefined) => v?.split(",").sort().join(",");
  const behind = on.filter((account) => {
    const held = read(account);
    return !(
      held.length > 0 &&
      held.every(
        (p) => p.BlockSets === signed.BlockSets && list(p.ProtectedPrincipals) === list(signed.ProtectedPrincipals),
      )
    );
  });
  return Array.from({ length: Math.ceil(behind.length / MEMBERS_PER_NOTICE) }, (_, n) =>
    behind.slice(n * MEMBERS_PER_NOTICE, (n + 1) * MEMBERS_PER_NOTICE),
  );
}

function memberProtectionNotice(accounts: readonly string[], known: boolean): string {
  if (!known) {
    return `The signed protected identities or block sets are not confirmed in member account ${accounts.join(", ")}: the deployment there could not be read or has not settled. Defend itself follows the signed list. The next scheduled check reads it again.`;
  }
  return `The signed protected identities or block sets are not confirmed in member account ${accounts.join(", ")}, so the session cutoff there may still use earlier values. Defend itself follows the signed list. To deploy them there, turn Defend off in Settings, then run warden defend on.`;
}

/** An approver's address AWS declined to subscribe once Defend was on. Never the address. */
function declinedNotice(s: ConfirmSubscriptionPlan): string {
  return `AWS declined the e-mail subscription for approver ${s.keeper_id} on the ${s.topic} topic, so its mail does not reach them. Check their confirmation address, subscribe it to that topic in Amazon SNS, then confirm it with warden alerts confirm. Other approvers are not affected.`;
}

/** A signed protection change the fence writer's stack does not hold yet, or (null) a stack that could not be read. */
function protectionNotice(code: GateCode | null): string {
  if (code === null) {
    return "The wardensec-member-defend stack could not be read, so whether the session cutoff there uses the signed protected identities and block sets is not known. Defend itself follows the signed list. The next scheduled check reads it again.";
  }
  return `The signed protected identities or block sets are not on the wardensec-member-defend stack yet (${code}), so the session cutoff there still uses the earlier values. Defend itself follows the signed list. Turning Defend off and on again deploys it.`;
}

/** An approver's address the topic does not hold, after the one Subscribe this record sends for it. Never the address. */
function unsubscribedNotice(s: ConfirmSubscriptionPlan): string {
  return `The e-mail subscription for approver ${s.keeper_id} is not on the ${s.topic} topic, so its mail does not reach them. Subscribe their confirmation address to that topic in Amazon SNS, then confirm it with warden alerts confirm. Other approvers are not affected.`;
}

/** How a Defend that is already on tells what changed since. */
interface StandingDefend {
  readonly tell: (detail: string) => void;
  readonly declines: boolean;
}

/** Drives one Defend stack to its derived values: its refusal, or null when they stand or it is left alone. */
async function driveStack(
  deps: ReconcileDeps,
  port: NonNullable<ReconcileDeps["defendDeploy"]>,
  p: DefendStackPlan,
  record: string,
  plans: JournalPlan[],
  report: (issue: { code: GateCode; detail: string }) => void,
): Promise<GateCode | null> {
  const stack = DEFEND_LABEL[p.kind];
  try {
    const earlier = await port.earlier?.(p, record);
    if (earlier === "unseen") return "GATE_ATTEMPT_UNKNOWN";
    if (earlier === "failed") return "GATE_CHANGE_SET_FAILED";
    if (earlier === "pending") return "GATE_DEPLOY_NOT_SETTLED";
    const live = await port.live(p);
    if (live === null && !p.create) return null;
    if (live !== null && Object.entries(p.params).every(([k, v]) => live[k] === v)) {
      const status = await port.status?.(p);
      if (status === undefined || (status !== null && SETTLED_STATUSES.has(status))) return null;
      return status?.endsWith("_IN_PROGRESS") ? "GATE_STACK_IN_PROGRESS" : "GATE_EXECUTE_PENDING";
    }
    const planned = await port.plan(p);
    if (!planned.ok) {
      plans.push({ stack, plan_sha256: null, executed: false, refusals: planned.refusals.map((r) => r.code) });
      const issue = planned.refusals[0];
      if (issue?.detail) report({ code: issue.code, detail: issue.detail });
      return firstCode(planned);
    }
    if (planned.plan.refusals.length > 0) {
      const codes = planned.plan.refusals.map((r) => r.code);
      plans.push({ stack, plan_sha256: planned.plan.plan_sha256, executed: false, refusals: codes });
      const issue = planned.plan.refusals[0];
      if (issue?.detail) report({ code: issue.code, detail: issue.detail });
      return firstCode(planned.plan);
    }
    const applied = await deps.apply(planned.plan.plan_sha256);
    plans.push({
      stack,
      plan_sha256: planned.plan.plan_sha256,
      executed: applied.ok && applied.executed,
      refusals: applied.ok ? [] : applied.refusals.map((r) => r.code),
    });
    if (!applied.ok) {
      const issue = applied.refusals[0];
      if (issue?.detail) report({ code: issue.code, detail: issue.detail });
      return firstCode(applied);
    }
    const status = await port.status?.(p);
    if (status === "ROLLBACK_COMPLETE") return "GATE_STACK_FAILED_CREATE";
    if (status !== undefined) {
      if (status === null || !SETTLED_STATUSES.has(status)) return "GATE_EXECUTE_PENDING";
      const confirmed = await port.live(p);
      if (confirmed === null) return "GATE_EXECUTE_PENDING";
      if (Object.entries(p.params).some(([k, v]) => confirmed[k] !== v)) return "GATE_CHANGE_SET_FAILED";
    }
  } catch {
    plans.push({ stack, plan_sha256: null, executed: false, refusals: ["GATE_EXECUTE_PENDING"] });
    return "GATE_EXECUTE_PENDING";
  }
  return null;
}

/** Whether the fence writer's stack holds the signed protections; null when it could not be read. */
async function protectionsStand(
  port: NonNullable<ReconcileDeps["defendDeploy"]>,
  p: DefendStackPlan,
): Promise<boolean | null> {
  const live = await port.live(p).catch(() => null);
  if (live === null) return null;
  return (["ProtectedPrincipals", "BlockSets"] as const).every(
    (name) => p.params[name] === undefined || live[name] === p.params[name],
  );
}

/**
 * Drives the Defend stacks in order (each one's outputs are a later one's facts), stopping at the first that fails,
 * then subscribes every proved confirmation address the topic does not hold. A stack that does not exist and may not
 * be created is left alone; a stack whose derived values already stand is not planned. Answers the record's refusal,
 * or null when everything it names stands. `standing` is given once Defend is on: a subscription that went missing since
 * is told through it, and is not the record's outcome. Its `declines` is set once the record was applied: until then an
 * address AWS declines refuses the record. After a staged activation the stacks are its approval's, and only the fence
 * writer's protections, which later signed changes move, are driven here.
 */
async function driveDefend(
  deps: ReconcileDeps,
  port: NonNullable<ReconcileDeps["defendDeploy"]>,
  activated: boolean,
  dd: DefendDeploy,
  plans: JournalPlan[],
  confirm: ConfirmRow[],
  pager: ConfirmRow[],
  standing: StandingDefend | null,
  report: (issue: { code: GateCode; detail: string }) => void,
): Promise<GateCode | null> {
  // where each confirmed keeper's words can reach them, for the act page and Health; never an address.
  for (const k of dd.unproved_keepers ?? []) confirm.push({ keeper_id: k, state: "unproved" });
  for (const k of dd.no_address_keepers ?? []) confirm.push({ keeper_id: k, state: "missing" });
  if (activated) {
    const writer = dd.stacks.find((p) => p.kind === "member-defend");
    const stands = writer === undefined ? true : await protectionsStand(port, writer);
    if (stands === null) standing?.tell(protectionNotice(null));
    if (writer !== undefined && stands === false) {
      const code = await driveStack(deps, port, writer, dd.record_sha256, plans, () => undefined);
      if (code !== null) standing?.tell(protectionNotice(code));
    }
  } else {
    for (const p of dd.stacks) {
      const refusal = await driveStack(deps, port, p, dd.record_sha256, plans, report);
      if (refusal !== null) return refusal;
    }
  }
  if (dd.subscriptions.length > 0) {
    let have: ReadonlySet<string> | null;
    try {
      have = await port.subscribed();
    } catch {
      have = null;
    }
    if (have === null) {
      for (const s of dd.subscriptions) confirm.push({ keeper_id: s.keeper_id, state: "unread" });
      plans.push({ stack: "defend-confirm", plan_sha256: null, executed: false, refusals: ["GATE_PARAM_NOT_READ"] });
      return "GATE_PARAM_NOT_READ";
    }
    const done = port.confirmed === undefined ? null : await port.confirmed().catch(() => null);
    const missing = dd.subscriptions.filter((s) => !have.has(s.endpoint));
    // A Subscribe that failed sent AWS's confirmation to nobody: that row is not known, never "pending".
    let refusal: GateCode | null = null;
    let lost: GateCode | null = null;
    const sent = new Set<string>();
    for (const s of missing) {
      const made = await subscribeOnce(deps.store, port, dd, s);
      if (made === true) sent.add(s.endpoint);
      if (made === false) {
        if (standing?.declines !== true) {
          refusal = "GATE_SNS_SUBSCRIPTION_DECLINED";
          break;
        }
        lost = "GATE_SNS_SUBSCRIPTION_DECLINED";
        standing.tell(declinedNotice(s));
      }
      if (typeof made !== "string") continue;
      const code = made === "pending" ? "GATE_ATTEMPT_UNKNOWN" : made;
      if (standing !== null && code === "GATE_ATTEMPT_UNKNOWN") {
        lost ??= code;
        standing.tell(unsubscribedNotice(s));
      } else refusal = code;
    }
    for (const s of dd.subscriptions) {
      const state =
        !have.has(s.endpoint) && !sent.has(s.endpoint)
          ? "unread"
          : done === null
            ? have.has(s.endpoint)
              ? "unread"
              : "pending"
            : done.has(s.endpoint)
              ? "confirmed"
              : "pending";
      confirm.push({ keeper_id: s.keeper_id, state });
    }
    if (missing.length > 0) {
      const told = refusal ?? lost;
      plans.push({
        stack: "defend-confirm",
        plan_sha256: null,
        executed: told === null,
        refusals: told === null ? [] : [told],
      });
      if (refusal !== null) return refusal;
    }
  }
  const paged = await drivePager(deps.store, port, dd, plans, pager, standing);
  if (paged !== null) return paged;
  if (dd.unproved.length > 0) return "GATE_PARAM_NOT_READ";
  if (dd.elsewhere.length > 0) return "GATE_OP_UNAVAILABLE";
  return null;
}

async function subscribeOnce(
  store: GateStore,
  port: NonNullable<ReconcileDeps["defendDeploy"]>,
  dd: DefendDeploy,
  sub: ConfirmSubscriptionPlan,
) {
  const token = paramSha256(JSON.stringify([sub.topic, sub.endpoint]));
  const issue = await beginAttempt(store, attemptKey(dd.record_sha256, `subscribe-${token}`), token);
  if (issue) return attemptCode(issue);
  return port.subscribe(sub, dd.applied_id).catch(() => "pending" as const);
}

/**
 * the first keeper's address on the pager topic, beside the confirm topic's, so Defend's act mails and the hub's
 * alarms reach a person. Subscribed only while `dd.pager.subscribe` (no alarm channel proved); a subscription the topic
 * holds is read and journalled either way, and never removed. The row says its state, never the address.
 */
async function drivePager(
  store: GateStore,
  port: NonNullable<ReconcileDeps["defendDeploy"]>,
  dd: DefendDeploy,
  plans: JournalPlan[],
  pager: ConfirmRow[],
  standing: StandingDefend | null,
): Promise<GateCode | null> {
  const pg = dd.pager ?? null;
  if (pg === null) return null;
  const s = pg.plan;
  const have = await port.subscribed(s.topic).catch(() => null);
  if (have === null) {
    pager.push({ keeper_id: s.keeper_id, state: "unread" });
    plans.push({ stack: "defend-pager", plan_sha256: null, executed: false, refusals: ["GATE_PARAM_NOT_READ"] });
    return "GATE_PARAM_NOT_READ";
  }
  if (!have.has(s.endpoint)) {
    if (!pg.subscribe) return null;
    const made = await subscribeOnce(store, port, dd, s);
    const refusal =
      typeof made === "string"
        ? made === "pending"
          ? "GATE_ATTEMPT_UNKNOWN"
          : made
        : made
          ? null
          : "GATE_SNS_SUBSCRIPTION_DECLINED";
    pager.push({ keeper_id: s.keeper_id, state: made === true ? "pending" : "unread" });
    plans.push({
      stack: "defend-pager",
      plan_sha256: null,
      executed: made === true,
      refusals: refusal === null ? [] : [refusal],
    });
    if (standing !== null && refusal === "GATE_ATTEMPT_UNKNOWN") standing.tell(unsubscribedNotice(s));
    else if (standing?.declines === true && refusal === "GATE_SNS_SUBSCRIPTION_DECLINED")
      standing.tell(declinedNotice(s));
    else return refusal;
    return null;
  }
  const done = port.confirmed === undefined ? null : await port.confirmed(s.topic).catch(() => null);
  pager.push({
    keeper_id: s.keeper_id,
    state: done === null ? "unread" : done.has(s.endpoint) ? "confirmed" : "pending",
  });
  return null;
}

/** The bell. Answers with the last run it wrote, or GATE_BELL_QUEUED behind the holder. */
export async function reconcile(deps: ReconcileDeps): Promise<GateResponse> {
  const take: Take = await takeLease(deps.store, deps.now);
  if (!take.held) {
    const notice: ReconcileNotice = {
      code: "GATE_BELL_QUEUED",
      detail: `run ${take.k} holds the lease; it runs once more for this ring`,
    };
    return { ok: true, op: "reconcile", seq: null, notices: [notice] };
  }
  const maxRuns = deps.maxRuns ?? 2;
  let k = take.k;
  let journal: PublishedJournal;
  const drift = new Set<string>();
  // A seal drift any run of the ring saw is told, as GATE_DRIFT is: a seal set back between runs was still moved.
  const seals = new Set<string>();
  const unread = new Set<string>();
  for (let run = 1; ; run++) {
    const observe = (deps.timeLeftMs?.() ?? Number.POSITIVE_INFINITY) >= 15_000;
    const [draft, observation] = await Promise.all([
      runOnce(deps, k),
      observe ? deps.observeStacks?.().catch(() => null) : null,
    ]);
    const { proposals, ...report } = draft;
    const decisions = new Map<string, Promise<JournalRecord | null>>();
    const resolved = await Promise.all(
      proposals.map(async (group) => ({
        ...group,
        rows: await Promise.all(
          group.rows.map(async (row) => {
            if (row.outcome !== "refused" || group.source === "history") return row;
            let held = decisions.get(row.record_sha256);
            if (!held) {
              held = recordDecision(deps.store, row.record_sha256);
              decisions.set(row.record_sha256, held);
            }
            const prior = await held;
            if (prior?.outcome === "refused") return prior;
            if (row.authority !== "gate") throw Error("missing persisted refusal authority");
            return row;
          }),
        ),
      })),
    );
    const records = await publishJournalRows(
      resolved,
      report.outcome === "ran" ? deps.verifiedOutcome : undefined,
      report.outcome === "ran" ? deps.verifiedFailure : undefined,
    );
    const result: PublishedJournal = { ...report, records };
    const global = deps.observedGlobalStack?.();
    journal =
      observation == null
        ? result
        : {
            ...result,
            stack_observation: {
              ...observation,
              ...(global == null || result.outcome !== "ran" ? {} : { hub_global: global }),
            },
          };
    for (const d of journal.drift) drift.add(d);
    for (const r of journal.refusals) if (r.code === "GATE_PARAM_NOT_READ") unread.add(r.detail);
    for (const r of journal.refusals) if (r.code === "GATE_SEAL_DRIFT") seals.add(r.detail);
    if ((await deps.store.putIfAbsent(journalKey(k), enc(journal))) === "exists") {
      throw new Error("reconcile: the journal of a held run is already written");
    }
    const timeLeft = deps.timeLeftMs?.() ?? Number.POSITIVE_INFINITY;
    if (run >= maxRuns || timeLeft < RUN_BUDGET_MS) break;
    const wait = (await deps.sealedWait?.().catch(() => null)) ?? null;
    if (wait !== null && deps.sleep !== undefined && timeLeft - wait >= RUN_BUDGET_MS) await deps.sleep(wait);
    else if (!(await rungDuring(deps.store, k))) break;
    if (!(await takeNext(deps.store, k, deps.now))) break;
    k += 1;
  }
  if (journal.outcome === "degraded") {
    return { ok: false, op: "reconcile", refusals: journal.refusals.map((r) => ({ ...r })) };
  }
  // A signed base value still waiting on the administrator is told every run (principle 6): the bell's callers discard
  // the answer, so the head counts it and an alarm pages on a day of it. One notice, within the answer's 64.
  const pending = journal.records.filter((r) => r.refusal === "GATE_BASE_ADMIN_ACT").length;
  const sealed: ReconcileNotice[] = [...seals].map((detail) => ({ code: "GATE_SEAL_DRIFT", detail }));
  const observation = journal.defend_deployment;
  const issue = observation?.issue;
  const deploymentNotice =
    observation !== undefined && issue !== undefined && observation.record !== null
      ? [
          {
            code: "GATE_PARAM_NOT_READ" as const,
            detail: `${DEFEND_PLAN_PREFIX}${issue.code}: ${issue.detail} (install service at ${new Date(observation.at_ms).toISOString()})`,
          },
        ]
      : [];
  const notices: ReconcileNotice[] = [
    ...deploymentNotice,
    ...sealed,
    ...[...drift].map((d): ReconcileNotice => ({ code: "GATE_DRIFT", detail: `${d}${DRIFT_DETAIL}` })),
    ...[...unread].map((detail): ReconcileNotice => ({ code: "GATE_PARAM_NOT_READ", detail })),
  ].slice(0, pending > 0 ? MAX_DRIFT - 1 : MAX_DRIFT);
  if (pending > 0) notices.push({ code: "GATE_BASE_ADMIN_ACT", detail: baseAdminPendingDetail(pending) });
  return { ok: true, op: "reconcile", seq: journal.seq, notices };
}

const BASE_ADMIN_DETAIL = " signed wardensec-base value(s) wait on the AWS administrator's own update";

/** The fixed words of the GATE_BASE_ADMIN_ACT notice for `n` records still not in force. */
export function baseAdminPendingDetail(n: number): string {
  return `${n}${BASE_ADMIN_DETAIL}`;
}

/** The count a GATE_BASE_ADMIN_ACT notice carries, or 0 for any other notice or words the gate does not write. */
export function baseAdminPendingOf(n: ReconcileNotice): number {
  if (n.code !== "GATE_BASE_ADMIN_ACT" || !n.detail.endsWith(BASE_ADMIN_DETAIL)) return 0;
  const head = n.detail.slice(0, -BASE_ADMIN_DETAIL.length);
  return /^[1-9][0-9]{0,5}$/.test(head) ? Number(head) : 0;
}

const UNREAD_DETAIL =
  ": the install service could not read this stack's parameters this run, so it judged and set nothing on it";
const UPDATE_UNCONFIRMED = ": the signed release update of this stack is not confirmed yet";
const DRIFT_DETAIL = " was neither the signed value nor the last one applied; reset";
const SEAL_DETAIL =
  " is a genesis seal whose live value is not the signed one; nothing plans it back, and its stack plans no other change until it is restored";

/** The `<stack>.<Parameter>` a GATE_DRIFT notice names, or null for any other notice. */
export function driftParamOf(n: ReconcileNotice): string | null {
  const tail = n.code === "GATE_DRIFT" ? DRIFT_DETAIL : n.code === "GATE_SEAL_DRIFT" ? SEAL_DETAIL : null;
  if (tail === null || !n.detail.endsWith(tail)) return null;
  return n.detail.slice(0, -tail.length);
}

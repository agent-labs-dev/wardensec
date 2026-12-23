import type { CloudWatchLogsClient } from "@aws-sdk/client-cloudwatch-logs";
import { ListSubscriptionsByTopicCommand, type SNSClient } from "@aws-sdk/client-sns";
import { defendConfig } from "../authority/kernel/defend-on.js";
import type { FoldState } from "../authority/kernel/fold.js";
import type { DefendConfig } from "../authority/kernel/kinds/defend.js";
import type { Clock } from "../aws/ratelimit.js";
import { readOnlyDefendS3 } from "../cli/defend-store.js";
import { type AnchorJudge, anchorJudgeFrom } from "../cli/verify-defend.js";
import {
  type AuditResult,
  type DefendKeyLookup,
  type DefendTrailRead,
  evaluateDefendAudit,
  owedCalls,
} from "../defend/audit.js";
import { pipelineCheck, readTimelineTexts } from "../defend/contain-read.js";
import { containSlow, inFlightPlans, type PipelineSample } from "../defend/contain-slow.js";
import { readCreatorHistoryStatus } from "../defend/creation-history-status.js";
import { DEFEND_READ_REASONS, type DefendUnread, defendIntegrity, SILENT_TICK_AGE_S } from "../defend/integrity.js";
import { ledgerCodes } from "../defend/ledger-codes.js";
import { type SignedActSession, signedActSessions } from "../defend/own-acts.js";
import {
  type RecomputeResult,
  recomputeVerdicts,
  verdictSplitReceipt,
  verdictSplitSignals,
  verdictSplitUnobserved,
} from "../defend/recompute.js";
import { besidesDeployRole, pathChanged } from "../defend/who-can-change.js";
import { ContainTimelineRecord } from "../lane/latency.js";
import type { AccountId, Region, Token } from "../model/index.js";
import type { DefendAnchor } from "../model/ledger.js";
import { stateKeys } from "../model/manifest.js";
import { GLOBAL_REGION } from "../model/primitives.js";
import type { RunProfile } from "../model/profile.js";
import { errorInfo } from "../obs/errors.js";
import { closedMember, logId } from "../obs/fields.js";
import type { ObsLog } from "../obs/log.js";
import { historyScopeSince } from "../rules/clauses/creation-history-scope.js";
import type { SelfCode } from "../rules/selfcodes/index.js";
import type { SelfSignal } from "../rules/types.js";
import { historyObject } from "../selfcheck/creator-history.js";
import {
  type DefendAuthorityView,
  type DefendRead,
  type DefendReads,
  type DefendSelfCheckResult,
  type DefendTrustingRole,
  defendAuthorityView,
  evaluateDefendSelfCheck,
} from "../selfcheck/defend.js";
import {
  type DefendDeployState,
  type DefendRolePresence,
  defendDeploying,
  deployingSignal,
  heldByDeployment,
  tickSince,
  undeployedDrift,
  withinDeployWindow,
  withinSettle,
} from "../selfcheck/defend-deploying.js";
import {
  A17PathRecord,
  DEPLOY_DATING_ROLES,
  type DefendReadPlan,
  type DefendReadPorts,
  type IamRead,
  type LedgerRead,
  pathNow,
  readDefendEstate,
  readDefendLedger,
  readDefendRoles,
  readRoleCreated,
  readTick,
  simulateOnly,
  type TickRead,
  whileOpen,
} from "../selfcheck/defend-reads.js";
import type { SelfCheckReceipt } from "../selfcheck/receipt.js";
import { StateStore } from "../state/s3.js";
import { type ActFact, defendActFacts } from "../verifier/act-facts.js";
import type { StoreOptions } from "../verifier/store.js";
import { transportFor } from "./collect.js";
import { type Composition, compositionOf } from "./composition.js";
import { type DefendTrailSource, defendTrailHours, lookupDefendKeys, readDefendLane } from "./defend-trail.js";
import type { Stage, StepContext } from "./lifecycle.js";
import { scanReadPass } from "./scan-read.js";
import type { StageDeps } from "./steps/common.js";

// Defend's proof every run, the self-check step's Defend half.

export interface DefendCheckInput {
  readonly deployRoleGeneration?: "1" | "2" | null;
  /** Epoch ms, from the run's clock. */
  readonly now: number;
  /** Each read's outcome and duration (selfcheck.defend.read); absent where a test drives the checks alone. */
  readonly log?: ObsLog;
  /** The run's clock for those durations; the node's when absent. */
  readonly clock?: Pick<Clock, "now">;
  readonly hub: AccountId;
  readonly home_region: string;
  readonly mgmt_account: AccountId | null;
  /** the Defend configuration in effect, or null when Defend is off. */
  readonly config: DefendConfig | null;
  readonly authority?: FoldState;
  /**
   * Whether Defend is on by a fold read after the estate (run/authority.ts defendOnNow); null or a throw is unread.
   * Absent: `config` decides alone.
   */
  readonly onNow?: (() => Promise<boolean | null>) | null;
  readonly accounts: DefendReadPlan["accounts"];
  readonly clusters: DefendReadPlan["clusters"];
  readonly ports: DefendReadPorts;
  /** The hub's CloudWatch Logs in its home region, where the verifier's echo group lives. */
  readonly logs: CloudWatchLogsClient | null;
  /** The state bucket that holds the undo ledger. */
  readonly ledger: StoreOptions | null;
  /** A17's recorded list (src/selfcheck/defend-reads.ts A17PathRecord); null when none was recorded. Throws when the
   *  read failed. */
  readonly a17Path: () => Promise<A17PathRecord | null>;
  /** the stored contain timeline records (defend/contain-read.ts); null or a throw is not read. */
  readonly timelines?: (() => Promise<readonly string[] | null>) | null;
  /** CloudTrail's `defend` family by account and region, already read; absent, `trailSource` reads it. */
  readonly trail?: readonly DefendTrailRead[];
  /**
   * where the trail is read while Defend is on: the lane's objects of the run's window and the lookups by ledger key
   * (src/run/defend-trail.ts). Absent or null, with no `trail`: reports its gap.
   */
  readonly trailSource?: DefendTrailSource | null;
  readonly signal?: AbortSignal;
  /** The run's profile: the estate half runs on the daily `full` run only. */
  readonly profile?: RunProfile;
  /**
   * this install's instance id and the keeper set at an authority anchor, for the verdict recompute. Absent, or a null
   * `anchors`: every accepted verdict is unproven, never agreed.
   */
  readonly recompute?: { readonly instance_id: string; readonly anchors: AnchorJudge | null };
  /**
   * the confirmation topic's e-mail subscriptions, confirmed and still pending; null or a throw is not read.
   * Absent: not read.
   */
  readonly confirmTopic?: (() => Promise<{ readonly confirmed: number; readonly pending: number } | null>) | null;
}

export interface DefendRunResult {
  readonly enabled: boolean;
  readonly creatorHistoryGap?: boolean;
  readonly signals: SelfSignal[];
  readonly receipts: SelfCheckReceipt[];
  /** The run anchor's `defend` block; null while Defend is off. */
  readonly anchor: DefendAnchor | null;
  /** Null on a `log` run, which keeps only the audit. */
  readonly selfcheck: DefendSelfCheckResult | null;
  readonly audit: AuditResult | null;
  /** the verdict recompute; null while off or when the ledger was not read. */
  readonly recompute: RecomputeResult | null;
  /** each act of the undo ledger as one fact (src/verifier/act-facts.ts); null while off or unread. */
  readonly acts: readonly ActFact[] | null;
  /** the act role's sessions of acts a person signed (defend/own-acts.ts); null while off or unread. */
  readonly sessions: readonly SignedActSession[] | null;
  /** Only a successful legacy lookup with no signed baseline establishes absence. */
  readonly pathBaselineAbsent?: true;
  /** How many identities besides the deploy role can change the verifier or signer now and at deployment. */
  readonly path: { readonly identities: number; readonly at_signed: number } | null;
  /** Defend signed on and its stacks still being created; null when it stands or is off. */
  readonly deploying: DefendDeployState | null;
  /** The first read the anchor's numbers need that was refused; null while off or when both were read. */
  readonly unread: DefendUnread | null;
}

const PARTITION = "aws";
const PATH_SUBJECT: Token = "defend.path";

function receiptOf(code: SelfCode, status: SelfCheckReceipt["status"], sentence: string | null): SelfCheckReceipt {
  return { code, status, sentence: status === "complete" ? null : sentence };
}

async function comparePath(
  i: DefendCheckInput,
  hubIam: DefendRead<IamRead> | undefined,
): Promise<{
  signal: SelfSignal | null;
  receipt: SelfCheckReceipt;
  counts: DefendRunResult["path"];
  baselineAbsent?: true;
}> {
  const code = "DEFEND_PATH_CHANGED";
  const unobserved = (why: string) => ({
    signal: null,
    counts: null,
    receipt: receiptOf(code, "unobserved", `Who can change Defend's verifier or signer was not compared: ${why}.`),
  });
  let record: A17PathRecord | null;
  try {
    const signed = i.authority?.genesis?.defend_deployment?.facts;
    if (signed) {
      const profile = signed.path_targets.find((t) => t.includes(":signer:"));
      const config = signed.path_targets.find((t) => t.includes(":code-signing-config:"));
      if (!profile || !config) return unobserved("The signed deployment targets lack signing resources");
      record = {
        v: 1,
        at: new Date(i.authority?.install?.genesis_lm ?? i.now).toISOString(),
        signing: { profile, config },
        named: [...new Set(signed.path_access.map((row) => row.split(" ")[0] as string))].sort(),
        targets: [...signed.path_targets],
      };
    } else record = await whileOpen(i.a17Path(), i.signal);
  } catch {
    return unobserved("A17's record could not be read");
  }
  if (record === null) return { ...unobserved("this installation has no recorded baseline"), baselineAbsent: true };
  const iam = i.ports.iam(i.hub);
  if (hubIam?.status !== "read" || iam === null) return unobserved("the hub's identities could not be read");
  if (i.deployRoleGeneration === null) return unobserved("the hub deploy role could not be read");
  const at = {
    partition: PARTITION,
    region: i.home_region,
    account: i.hub,
    ...(i.deployRoleGeneration === "2" ? { deployRoleSuffix: "V2" as const } : {}),
  };
  const now = await pathNow(
    simulateOnly(iam, i.signal),
    hubIam.value.arns,
    at,
    record.signing,
    record.targets,
    i.recompute?.instance_id,
  );
  if (now.status !== "read") return unobserved("IAM did not answer for every identity in the hub");
  const changed = pathChanged(record.named, now.named);
  return {
    counts: { identities: besidesDeployRole(now.named, at), at_signed: besidesDeployRole(record.named, at) },
    signal:
      changed === null
        ? null
        : {
            code,
            account: i.hub,
            subject: PATH_SUBJECT,
            facts: { added: changed.added.length, removed: changed.removed.length },
          },
    receipt: receiptOf(code, "complete", null),
  };
}

function tickAgeOf(tick: TickRead, now: number): number | null {
  if (tick.status !== "read") return null;
  return tick.last_healthy_ms === null
    ? SILENT_TICK_AGE_S
    : Math.max(0, Math.floor((now - tick.last_healthy_ms) / 1000));
}

function auditReceipts(audit: AuditResult): SelfCheckReceipt[] {
  // Each code is complete only over the half it is proven from: a write with no entry needs the whole trail and the
  // ledger; a call with no write needs the ledger and a covering read of each call, the lane's or a lookup.
  const whole = audit.c10.whole;
  const c10Sentence =
    "Defend's footprint was not proven whole: the trail of Defend's sessions or the undo ledger was not read everywhere.";
  const gap = (read: string) => audit.gaps.some((g) => g.control === "C11" && g.read === read);
  return [
    receiptOf("DEFEND_UNLEDGERED_WRITE", whole.from_trail ? "complete" : "partial", c10Sentence),
    receiptOf("DEFEND_UNCONFIRMED", whole.from_ledger ? "complete" : "partial", c10Sentence),
    receiptOf("DEFEND_IDENTITY_SPOOFED", whole.trail ? "complete" : "partial", c10Sentence),
    receiptOf(
      "DEFEND_VERIFIER_SILENT",
      gap("tick") ? "unobserved" : "complete",
      "The verifier's healthy scheduled scans could not be read, so whether it is silent is not known.",
    ),
    receiptOf(
      "DEFEND_REVERT_OVERDUE",
      gap("live") ? "unobserved" : "complete",
      "The undo ledger could not be read, so whether a revert is overdue is not known.",
    ),
  ];
}

type ReadOutcome = { outcome: "read" | "refused" | "partial"; reason: string | null; count: number };

const tickOutcome = (t: TickRead): ReadOutcome =>
  t.status === "read"
    ? { outcome: "read", reason: null, count: 1 }
    : { outcome: "refused", reason: t.reason, count: 0 };
const ledgerOutcome = (l: LedgerRead): ReadOutcome =>
  l.status === "read"
    ? { outcome: "read", reason: null, count: l.entries.length }
    : { outcome: "refused", reason: l.reason, count: 0 };
function laneOutcome(t: readonly DefendTrailRead[]): ReadOutcome {
  const refused = t.find((r) => r.read.status !== "read");
  const events = t.reduce((n, r) => n + (r.read.status === "read" ? r.read.value.events.length : 0), 0);
  return refused === undefined || refused.read.status === "read"
    ? { outcome: "read", reason: null, count: events }
    : { outcome: "refused", reason: refused.read.reason, count: events };
}
function keysOutcome(k: readonly DefendKeyLookup[]): ReadOutcome {
  const refused = k.filter((r) => r.read.status !== "read");
  const first = refused[0]?.read;
  return {
    outcome: refused.length === 0 ? "read" : refused.length === k.length ? "refused" : "partial",
    reason: first !== undefined && first.status !== "read" ? first.reason : null,
    count: k.length,
  };
}

// One line per read (selfcheck.defend with its `read`): how it ended and how long it took, so no stretch is silent.
async function timedRead<T>(
  i: DefendCheckInput,
  read: "tick" | "ledger" | "lane" | "keys",
  work: () => Promise<T>,
  outcomeOf: (v: T) => ReadOutcome,
): Promise<T> {
  const now = () => (i.clock ?? Date).now();
  const started = now();
  try {
    const v = await work();
    const o = outcomeOf(v);
    i.log?.info("selfcheck.defend", {
      read,
      outcome: o.outcome,
      reason: o.reason === null ? null : closedMember(DEFEND_READ_REASONS, o.reason),
      count: o.count,
      duration_ms: now() - started,
    });
    return v;
  } catch (e) {
    i.log?.warn("selfcheck.defend", {
      read,
      outcome: "failed",
      duration_ms: now() - started,
      error: errorInfo(e),
    });
    throw e;
  }
}

// A failed read leaves the run start's view to decide.
async function askedNow(i: DefendCheckInput): Promise<boolean | null> {
  if (i.onNow == null) return null;
  try {
    return await whileOpen(i.onNow(), i.signal);
  } catch {
    return null;
  }
}

async function readHistoryGap(i: DefendCheckInput): Promise<boolean> {
  if (i.config === null) return false;
  const store = i.ledger;
  if (store === null) return true;
  const { accounts } = i.config.scope;
  const since = i.authority ? historyScopeSince(i.authority, i.config, i.now) : null;
  let gap = false;
  for (let offset = 0; offset < accounts.length; offset += 4) {
    if (i.signal?.aborted) return true;
    const statuses = await whileOpen(
      Promise.all(
        accounts
          .slice(offset, offset + 4)
          .map((account) => readCreatorHistoryStatus((key) => historyObject(store, key), account, i.now, since)),
      ),
      i.signal,
    ).catch(() => null);
    if (statuses === null || i.signal?.aborted) return true;
    for (const status of statuses) {
      const ready = status.state === "ready";
      gap ||= !ready;
      i.log?.[ready ? "info" : "warn"]("selfcheck.defend", {
        outcome: status.reason ?? (ready ? "history_ready" : "history_gap"),
        account_id: logId("account_id", status.account),
        age_ms: status.lag,
        count: status.missingDays.length,
      });
    }
  }
  return gap;
}

export async function runDefendChecks(i: DefendCheckInput): Promise<DefendRunResult> {
  const view = defendAuthorityView(i.config, { hub: i.hub, partition: PARTITION, mgmt_account: i.mgmt_account });
  const signals: SelfSignal[] = [];
  const receipts: SelfCheckReceipt[] = [];
  // The estate half reads every account, region and cluster: it is the daily run's.
  const full = i.profile !== "log";
  let selfcheck: DefendSelfCheckResult | null = null;
  let hubIam: DefendRead<IamRead> | undefined;
  let estateReads: DefendReads | null = null;
  if (full) {
    const estate = await readDefendEstate(i.ports, {
      accounts: i.accounts,
      clusters: i.clusters,
      org_accounts: view.scope
        .filter((s) => s.hold === "organisation" && s.account !== i.mgmt_account)
        .map((s) => s.account),
      ...(i.signal === undefined ? {} : { signal: i.signal }),
    });
    const judged = {
      hub_account: i.hub,
      accounts: i.accounts.map((a) => a.account),
      authority: view,
      reads: estate.reads,
    };
    selfcheck = evaluateDefendSelfCheck(judged);
    // residue is judged by the ledger as it stands after the reads, and the ledger is read only when it matters.
    if (selfcheck.signals.some((s) => s.code === "DEFEND_RESIDUE") && (await askedNow(i)) === true)
      selfcheck = evaluateDefendSelfCheck(judged, true);
    signals.push(...selfcheck.signals);
    receipts.push(...selfcheck.receipts);
    hubIam = estate.iam.get(i.hub);
    estateReads = estate.reads;
  }
  if (!view.enabled) {
    // Off: nothing can be silent or overdue, so yesterday's findings may resolve.
    receipts.push(
      receiptOf("DEFEND_VERIFIER_SILENT", "complete", null),
      receiptOf("DEFEND_REVERT_OVERDUE", "complete", null),
      receiptOf("DEFEND_VERDICT_SPLIT", "complete", null),
      receiptOf("CONTAIN_PIPELINE_SLOW", "complete", null),
      receiptOf("CONTAIN_SLOW", "complete", null),
      receiptOf("DEFEND_DEPLOYING", "complete", null),
      receiptOf("DEFEND_CONFIRM_UNSUBSCRIBED", "complete", null),
    );
    return {
      enabled: false,
      signals,
      receipts,
      anchor: null,
      selfcheck,
      audit: null,
      recompute: null,
      acts: null,
      sessions: null,
      path: null,
      deploying: null,
      unread: null,
    };
  }

  let path: DefendRunResult["path"] = null;
  let pathBaselineAbsent = false;
  if (full) {
    const compared = await comparePath(i, hubIam);
    if (compared.signal !== null) signals.push(compared.signal);
    receipts.push(compared.receipt);
    path = compared.counts;
    pathBaselineAbsent = compared.baselineAbsent === true;
  }

  // The tick, ledger, lane and history are independent reads.
  const source = i.trail === undefined ? (i.trailSource ?? null) : null;
  const [tick, ledger, laneTrail, creatorHistoryGap] = await Promise.all([
    i.logs === null
      ? ({ status: "refused", reason: "no_session" } as const)
      : timedRead(i, "tick", () => readTick(i.logs as CloudWatchLogsClient, i.now, i.signal), tickOutcome),
    i.ledger === null
      ? ({ status: "refused", reason: "no_session" } as const)
      : timedRead(i, "ledger", () => readDefendLedger(i.ledger as StoreOptions, i.signal), ledgerOutcome),
    source === null
      ? null
      : timedRead(
          i,
          "lane",
          () => whileOpen(readDefendLane(source, { now: i.now, accounts: i.accounts }), i.signal),
          laneOutcome,
        ),
    readHistoryGap(i),
  ]);
  // the trail of Defend's sessions over the run's window, and a lookup by each key the ledger owes one.
  const trail: readonly DefendTrailRead[] = laneTrail ?? i.trail ?? [];
  let confirm: DefendKeyLookup[] | undefined;
  if (source !== null && ledger.status === "read") {
    const since = i.now - source.window_hours * 3_600_000;
    const owed = owedCalls(ledger.entries, i.now, since, GLOBAL_REGION);
    confirm = await timedRead(
      i,
      "keys",
      () => whileOpen(lookupDefendKeys(source, owed, i.now, i.signal), i.signal),
      keysOutcome,
    );
  }
  const audit = evaluateDefendAudit({
    now: i.now,
    hub_account: i.hub,
    iam_region: GLOBAL_REGION,
    accounts: i.accounts.map((a) => a.account),
    enabled: true,
    ledger: ledger.status === "read" ? { status: "read", value: ledger.entries } : ledger,
    trail,
    ...(confirm === undefined ? {} : { confirm }),
    seen: [],
    tick:
      tick.status === "read"
        ? {
            status: "read",
            value: {
              last_healthy_at: tick.last_healthy_ms === null ? null : new Date(tick.last_healthy_ms).toISOString(),
            },
          }
        : tick,
    live:
      ledger.status === "read"
        ? {
            status: "read",
            value: [...ledger.state.active.values()].map((a) => ({
              act12: a.act12,
              item: Number(a.item ?? 0),
              expires_at: a.expires_at,
            })),
          }
        : ledger,
  });
  signals.push(...audit.signals);
  receipts.push(...auditReceipts(audit));

  const recompute =
    ledger.status === "read"
      ? recomputeVerdicts({
          entries: ledger.entries,
          env: { instance_id: i.recompute?.instance_id ?? "", hub_account_id: i.hub },
          anchors: i.recompute?.anchors ?? null,
        })
      : null;
  if (recompute !== null) signals.push(...verdictSplitSignals(recompute, i.hub));
  receipts.push(recompute === null ? verdictSplitUnobserved() : verdictSplitReceipt(recompute));

  // what the verifier recorded, routed to V-025 (night watch's firings among it: the notifier's webhook), and the
  // Defend act facts, built here in production from the ledger this run already read.
  const routed = ledgerCodes(
    ledger.status === "read" ? ledger.entries : null,
    ledger.status === "read" ? ledger.state.paused : null,
    i.now,
    i.hub,
  );
  signals.push(...routed.signals);
  receipts.push(...routed.receipts);
  const acts =
    ledger.status === "read" ? defendActFacts({ entries: ledger.entries, state: ledger.state }, 0).acts : null;
  // what proves a call by the act role Defend's own signed work: the sessions the ledger recorded for a signed act,
  // less every act whose accepted verdict or firing this run's recompute disproved (its calls are judged as anyone's).
  const disproven = new Set(
    (recompute?.splits ?? []).filter((x) => x.kind === "accepted" || x.kind === "standing_fired").map((x) => x.act12),
  );
  const sessions = ledger.status === "read" ? signedActSessions(ledger.entries, { disproven }) : null;

  // a signed plan whose now tranche the verifier took and has not brought to rest five minutes on, every run, from the
  // ledger this run read (contain-slow.ts `inFlightPlans`): CONTAIN_SLOW, at once.
  const slow = ledger.status === "read" ? containSlow(inFlightPlans(ledger.entries), i.now, i.hub) : null;
  if (slow !== null) signals.push(...slow);
  receipts.push(
    receiptOf(
      "CONTAIN_SLOW",
      slow === null ? "unobserved" : "complete",
      "The undo ledger could not be read, so whether a signed plan is slow to take effect is not known.",
    ),
  );

  // Warden's own detect-to-plan over the last 24 hours of contain timelines, every run.
  const texts = i.timelines == null ? null : await i.timelines().catch(() => null);
  const pipeline = pipelineCheck(texts === null ? null : pipelineSamples(texts), i.now, i.hub);
  if (pipeline.signal !== null) signals.push(pipeline.signal);
  receipts.push(
    receiptOf(
      "CONTAIN_PIPELINE_SLOW",
      pipeline.read ? "complete" : "unobserved",
      "The contain timelines could not be read, so whether Warden's own detect-to-plan is slow is not known.",
    ),
  );

  // a Defend whose stacks are still being created holds what is only their absence as one attention code.
  const onSince = await deployAnchor(i, hubIam);
  const roles = withinSettle(i.now, onSince) ? await defendRolesNow(i, view, estateReads) : [];
  const deploying = defendDeploying({
    now: i.now,
    on_since_ms: onSince,
    roles,
    verifier_ticked: onSince === null ? null : await tickedSince(i, tick, onSince),
  });
  if (deploying !== null) {
    const kept = signals.filter((s) => !heldByDeployment(deploying, s));
    signals.length = 0;
    signals.push(...kept, deployingSignal(i.hub, deploying));
  } else if (!full && !withinDeployWindow(i.now, onSince)) {
    // Past the window the hourly check says a role still absent is drift, as the daily run does.
    signals.push(...undeployedDrift(roles));
  }
  receipts.push(receiptOf("DEFEND_DEPLOYING", "complete", null));
  // while Defend is still being deployed its topic may not stand yet; DEFEND_DEPLOYING says so.
  // Nothing read while it waits, so a finding of it held open stays UNOBSERVED, never resolved.
  const subscribed = deploying === null ? await confirmCheck(i) : null;
  if (subscribed?.signal != null) signals.push(subscribed.signal);
  receipts.push(
    subscribed?.receipt ??
      receiptOf(
        "DEFEND_CONFIRM_UNSUBSCRIBED",
        "unobserved",
        "Defend is still being deployed, so whether its confirmation topic has a confirmed subscription was not read.",
      ),
  );

  const integrity =
    ledger.status === "read"
      ? defendIntegrity({ state: ledger.state, entries: ledger.entries, last_healthy_tick_ms: null, now: i.now })
      : null;
  const anchor: DefendAnchor = {
    head_seq: ledger.status === "read" ? (ledger.state.tip?.seq ?? null) : null,
    head_hash: ledger.status === "read" ? (ledger.state.tip?.hash ?? null) : null,
    live: integrity?.live ?? null,
    applied_24h: integrity?.applied_24h ?? null,
    reverted_24h: integrity?.reverted_24h ?? null,
    refused_24h: integrity?.refused_24h ?? null,
    revert_overdue:
      ledger.status === "read" ? audit.signals.filter((s) => s.code === "DEFEND_REVERT_OVERDUE").length : null,
    paused: integrity?.paused ?? null,
    tick_age_s: tickAgeOf(tick, i.now),
  };
  const unread: DefendUnread | null =
    ledger.status !== "read"
      ? { read: "ledger", reason: closedMember(DEFEND_READ_REASONS, ledger.reason) }
      : tick.status !== "read"
        ? { read: "tick", reason: closedMember(DEFEND_READ_REASONS, tick.reason) }
        : null;
  return {
    enabled: true,
    creatorHistoryGap,
    signals,
    receipts,
    anchor,
    selfcheck,
    audit,
    recompute,
    acts,
    sessions,
    path,
    ...(pathBaselineAbsent && { pathBaselineAbsent: true }),
    deploying,
    unread,
  };
}

/**
 * When Defend's deployment began: a `defend.enable`'s effect; for genesis's choice (on only once the A17 readback is on
 * the hub role), when IAM created the verifier's role, which A17's stack creates first, or, before that role exists, the
 * hub's own role, so a run between the readback and A17's stack is bounded by the install's age. Null when unread.
 */
async function deployAnchor(i: DefendCheckInput, hubIam: DefendRead<IamRead> | undefined): Promise<number | null> {
  const config = i.config;
  if (config === null) return null;
  if (config.source === "record") return config.since_ms;
  if (hubIam?.status === "read") {
    const c = hubIam.value.created;
    return c["Wardensec-Defend-Verifier"] ?? c["Wardensec-Hub-ReadOnly"];
  }
  try {
    const iam = i.ports.iam(i.hub);
    if (iam === null) return null;
    for (const role of DEPLOY_DATING_ROLES) {
      const at = await readRoleCreated(iam, role, i.signal);
      if (at !== null) return at;
    }
  } catch {
    // A refused read or session dates nothing; nothing is held.
  }
  return null;
}

/** Whether the verifier wrote a healthy tick since the deployment began: the hour's read, or one read back to then. */
async function tickedSince(i: DefendCheckInput, tick: TickRead, onSince: number): Promise<boolean | null> {
  if (tick.status !== "read") return null;
  if (tick.last_healthy_ms !== null) return true;
  if (!withinDeployWindow(i.now, onSince) || i.logs === null) return false;
  const since = await readTick(i.logs, i.now, i.signal, tickSince(onSince));
  return since.status === "read" ? since.last_healthy_ms !== null : null;
}

/** Every role the signed scope says a Defend stack creates: the act role in each account, the Kubernetes role where a
 *  Defend cluster is. */
function requiredRoles(view: DefendAuthorityView): { account: AccountId; role: DefendTrustingRole }[] {
  const clusterAccounts = new Set(view.clusters.map((c) => c.account));
  return [...new Set(view.scope.map((s) => s.account))].flatMap((account) => [
    { account, role: "Wardensec-Defend-Act" as const },
    ...(clusterAccounts.has(account) ? [{ account, role: "Wardensec-Defend-K8s" as const }] : []),
  ]);
}

/** Each required role as the run read it: the daily run's estate read, or one GetRole each on the hourly check. */
async function defendRolesNow(
  i: DefendCheckInput,
  view: DefendAuthorityView,
  estate: DefendReads | null,
): Promise<DefendRolePresence[]> {
  const want = requiredRoles(view);
  if (estate !== null) {
    return want.map(({ account, role }) => {
      const r = estate.trust.find((t) => t.account === account && t.role === role)?.read;
      return { account, role, present: r?.status === "read" ? r.value !== null : null };
    });
  }
  const out: DefendRolePresence[] = [];
  for (const account of new Set(want.map((w) => w.account))) {
    const roles = want.filter((w) => w.account === account).map((w) => w.role);
    const got = await (async () => {
      const iam = i.ports.iam(account);
      return iam === null ? null : await readDefendRoles(iam, roles, i.signal);
    })().catch(() => null);
    for (const role of roles) out.push({ account, role, present: got?.get(role) ?? null });
  }
  return out;
}

/** What CONTAIN_PIPELINE_SLOW reads of each stored timeline record that parses exactly; one that does not is left out. */
export function pipelineSamples(texts: readonly string[]): PipelineSample[] {
  const out: PipelineSample[] = [];
  for (const t of texts) {
    let r: ReturnType<typeof ContainTimelineRecord.safeParse>;
    try {
      r = ContainTimelineRecord.safeParse(JSON.parse(t));
    } catch {
      continue;
    }
    if (!r.success) continue;
    out.push({ drill: r.data.drill, planned_ms: r.data.marks.t4, detect_to_plan_s: r.data.figures_s.detect_to_plan });
  }
  return out;
}

/**
 * a second reading's four words go to the confirmation topic; with no confirmed subscription there they reach no
 * approver. Counts only: the scanner holds no address, and which approver's is missing is the install service's to say
 * (its journal, the act page).
 */
async function confirmCheck(i: DefendCheckInput): Promise<{ signal: SelfSignal | null; receipt: SelfCheckReceipt }> {
  const code = "DEFEND_CONFIRM_UNSUBSCRIBED";
  let read: { readonly confirmed: number; readonly pending: number } | null = null;
  try {
    read = i.confirmTopic == null ? null : await i.confirmTopic();
  } catch {
    read = null;
  }
  if (read === null) {
    const why =
      "Warden could not list the subscriptions on Defend's confirmation topic, so whether the four words reach an approver is not known.";
    return { signal: null, receipt: receiptOf(code, "unobserved", why) };
  }
  const signal: SelfSignal | null =
    read.confirmed > 0
      ? null
      : {
          code,
          account: i.hub,
          region: i.home_region,
          subject: read.pending > 0 ? "subscription_unconfirmed" : "no_subscription",
          facts: { confirmed: 0, pending: read.pending },
        };
  return { signal, receipt: receiptOf(code, "complete", null) };
}

/** The confirm topic's e-mail subscriptions, confirmed and pending, read with the scanner's own session. */
async function confirmTopicCounts(
  sns: SNSClient,
  hub: AccountId,
  region: string,
  signal: AbortSignal,
): Promise<{ readonly confirmed: number; readonly pending: number }> {
  // wardensec-defend.yaml ConfirmTopic, the name the install service subscribes to (gate/derived/defend.ts).
  const topic = `arn:${PARTITION}:sns:${region}:${hub}:wardensec-defend-confirm`;
  let confirmed = 0;
  let pending = 0;
  let next: string | undefined;
  for (let page = 0; page < 10; page += 1) {
    const out = await scanReadPass("defend_checks", () =>
      sns.send(new ListSubscriptionsByTopicCommand({ TopicArn: topic, NextToken: next }), {
        abortSignal: signal,
      }),
    );
    for (const x of out.Subscriptions ?? []) {
      if (x.Protocol !== "email") continue;
      // SNS lists an unconfirmed subscription as "PendingConfirmation" (or "Deleted"): neither delivers anything.
      if (x.SubscriptionArn?.startsWith("arn:") === true) confirmed += 1;
      else pending += 1;
    }
    next = out.NextToken;
    if (next === undefined) break;
  }
  return { confirmed, pending };
}

/** Every Defend code the proof answers for, by profile: the daily run's estate half and audit, the hourly run's audit. */
export const DEFEND_AUDIT_CODES = Object.freeze([
  "DEFEND_UNLEDGERED_WRITE",
  "DEFEND_UNCONFIRMED",
  "DEFEND_IDENTITY_SPOOFED",
  "DEFEND_VERIFIER_SILENT",
  "DEFEND_REVERT_OVERDUE",
  "DEFEND_VERDICT_SPLIT",
  "CONTAIN_PIPELINE_SLOW",
  "CONTAIN_SLOW",
  "DEFEND_DEPLOYING",
  "DEFEND_CONFIRM_UNSUBSCRIBED",
] as const satisfies readonly SelfCode[]);
export const DEFEND_ESTATE_CODES = Object.freeze([
  "DEFEND_RESIDUE",
  "DEFEND_DRIFT",
  "DEFEND_GUARD_ABSENT",
  "PROTECTION_SQUATTED",
  "DEFEND_BREAKGLASS_UNSIGNED",
  "DEFEND_PATH_CHANGED",
] as const satisfies readonly SelfCode[]);

/**
 * The receipts of a run whose Defend proof gave no result: it threw, ran out of its wall, or never ran. Each code the
 * profile covers is unobserved, so yesterday's Defend findings are held, never resolved with no proof (principles 6
 * and 7).
 */
export function defendUnobserved(profile: RunProfile | undefined): SelfCheckReceipt[] {
  const sentence =
    "Defend's proof did not finish this run, so whether the verifier is silent, a revert is overdue or Defend drifted is not known.";
  const codes: readonly SelfCode[] =
    profile === "log" ? DEFEND_AUDIT_CODES : [...DEFEND_ESTATE_CODES, ...DEFEND_AUDIT_CODES];
  return codes.map((code) => receiptOf(code, "unobserved", sentence));
}

/** What the proof leaves for its own end: the run's remaining wall minus this, so its result lands before the step's. */
export const DEFEND_MARGIN_MS = 5_000;

/** The run's own ports onto the reads adapter: the broker's sessions and the run's client factory. */
function defendPorts(ctx: StepContext, c: Composition, deps: StageDeps, home: Region): DefendReadPorts {
  const client = <S extends "iam" | "ec2" | "eks" | "organizations">(
    service: S,
    account: AccountId,
    region: Region,
  ) => {
    const scope = ctx.broker.scope(account, region);
    return scope === null ? null : ctx.clients.client(service, scope);
  };
  return {
    iam: (account) => client("iam", account, home),
    ec2: (account, region) => client("ec2", account, region as Region),
    eks: (account, region) => client("eks", account, region as Region),
    organizations: () => null,
    k8s: async () => await transportFor(ctx, c, deps),
  };
}

/** Wraps the collection stage: Defend's proof runs after it, inside the same wall (src/run/steps/collect_aws.ts). */
export function defendChecksAfter(inner: Stage, deps: StageDeps): Stage {
  return async (ctx, a) => {
    const outcome = await inner(ctx, a);
    const plan = a.plan;
    if (plan === undefined || !ctx.run.config.config.aws.enabled) return outcome;
    const c = compositionOf(a);
    if (c.authority === null) {
      ctx.log.warn("selfcheck.defend.unread", { reason: "no_authority" });
      return outcome;
    }
    const config = ctx.run.config.config;
    // Bounded by the step's own wall: every read takes this signal, so a slow estate leaves unobserved receipts
    // (analyse.ts) rather than an abandoned stage and resolved findings.
    const budget = ctx.deadline.remaining() - DEFEND_MARGIN_MS;
    const on = defendConfig(c.authority.held) !== null;
    if (budget <= 0) {
      ctx.log.warn("selfcheck.defend.unread", { reason: "no_time" });
      if (on) c.defendSkipped = { read: "ledger", reason: "BudgetExhausted" };
      return outcome;
    }
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), budget);
    // The run's own deadline ends the process; this timer never keeps it alive.
    timer.unref?.();
    const onRun = () => stop.abort();
    if (ctx.signal.aborted) stop.abort();
    else ctx.signal.addEventListener("abort", onRun, { once: true });
    const home = ctx.run.home_region;
    const hubScope = ctx.broker.scope(plan.hub_account, home);
    const { org: resolution } = plan;
    const mgmt = resolution.management_account;
    const ports = defendPorts(ctx, c, deps, home);
    try {
      const trailPorts =
        deps.defendTrail === undefined
          ? null
          : await deps.defendTrail(ctx, { account: plan.hub_account, region: home });
      const now = ctx.run.clock.now();
      const result = await runDefendChecks({
        deployRoleGeneration: c.deployRoleGeneration,
        now,
        log: ctx.log,
        clock: ctx.run.clock,
        hub: plan.hub_account,
        home_region: home,
        mgmt_account: mgmt,
        config: defendConfig(c.authority.held),
        authority: c.authority.held,
        onNow: c.defendOnNow,
        accounts: plan.accounts
          .filter((p) => p.status === "OK")
          .map((p) => ({ account: p.account, regions: plan.regions_by_account[p.account] ?? p.regions })),
        clusters: plan.clusters.map((k) => ({
          account: k.account,
          region: k.region,
          cluster: k.name,
          resident: plan.resident !== null && plan.resident.account === k.account && plan.resident.name === k.name,
        })),
        ports: {
          ...ports,
          organizations: () =>
            mgmt === null || hubScope === null ? null : ctx.clients.client("organizations", hubScope),
        },
        logs: hubScope === null ? null : ctx.clients.client("logs", hubScope),
        ledger:
          hubScope === null
            ? null
            : {
                s3: readOnlyDefendS3(ctx.clients.client("s3", hubScope)),
                bucket: config.state.bucket,
                instance: config.instance_id,
              },
        a17Path: async () => {
          if (hubScope === null) throw new Error("no hub session");
          const store = new StateStore({
            s3: ctx.clients.client("s3", hubScope),
            bucket: config.state.bucket,
            instance_id: config.instance_id,
            log: ctx.log,
          });
          return await scanReadPass("defend_checks", () =>
            store.getJson(A17PathRecord, stateKeys.a17Path(config.instance_id)),
          );
        },
        timelines:
          hubScope === null
            ? null
            : () =>
                readTimelineTexts(
                  new StateStore({
                    s3: ctx.clients.client("s3", hubScope),
                    bucket: config.state.bucket,
                    instance_id: config.instance_id,
                    log: ctx.log,
                  }),
                  config.instance_id,
                ),
        signal: stop.signal,
        profile: config.scan.profile,
        confirmTopic:
          hubScope === null
            ? null
            : () => confirmTopicCounts(ctx.clients.client("sns", hubScope), plan.hub_account, home, stop.signal),
        trailSource:
          trailPorts === null
            ? null
            : {
                ports: trailPorts,
                window_hours: defendTrailHours(now, c.eventScopes),
                clock: ctx.run.clock,
                log: ctx.log,
                run_id: ctx.run.run_id,
                hub: { account: plan.hub_account, region: home },
              },
        recompute: {
          instance_id: config.instance_id,
          // The authority fold's own read: the chain says whether an anchor is real, and the keeper set at it is that
          // ledger folded as it stood then.
          anchors:
            c.authority.input === undefined
              ? null
              : anchorJudgeFrom({
                  input: c.authority.input,
                  now: c.authority.now,
                  aws_answers: c.authority.aws_answers,
                }),
        },
      });
      c.defend = result;
      c.signals.push(...result.signals);
      ctx.log.info("selfcheck.defend", {
        enabled: result.enabled,
        signals: result.signals.length,
        incomplete: result.receipts.filter((r) => r.status !== "complete").length,
      });
    } catch (e) {
      // No result: analyse.ts holds every Defend code this profile covers as unobserved (defendUnobserved).
      ctx.log.warn("selfcheck.defend.failed", { error: errorInfo(e) });
      if (on) c.defendSkipped = { read: "ledger", reason: "ReadFailed" };
    } finally {
      clearTimeout(timer);
      ctx.signal.removeEventListener("abort", onRun);
    }
    return outcome;
  };
}

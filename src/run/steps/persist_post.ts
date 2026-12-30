import { ListSubscriptionsByTopicCommand } from "@aws-sdk/client-sns";
import { caseResponseOf } from "../../console/model/case-response.js";
import type { PlanView } from "../../console/model/cases.js";
import { REOPEN_WINDOW_DAYS } from "../../diff/lifecycle.js";
import { intelBlockOf, loadModelPrices, type ModelPrices } from "../../llm/spend.js";
import { BOARD_HELD_MAX, type HeldQuiet } from "../../model/board-quiet.js";
import { CaseIndex } from "../../model/case-index.js";
import {
  type Finding,
  type PolicyDeltaSummary,
  RunLedgerRecord,
  SCHEMA_VERSION,
  type SnapshotManifest,
  sha256Hex,
  stateKeys,
  type Token,
} from "../../model/index.js";
import { type LedgerDelivery, NOT_PUSHED } from "../../model/ledger.js";
import type { IsoDateTime, Tid } from "../../model/primitives.js";
import { EnrolmentId, type InstanceId } from "../../model/primitives.js";
import { type CollectorReceipt, receiptExpected } from "../../model/receipt.js";
import { rollResolvedIndex, rollRevocations } from "../../model/resolved.js";
import { RunDeliveries, RunDeliveryRecord } from "../../model/run-delivery.js";
import { signedModelRuleDeclared } from "../../model/scanner-route.js";
import { emberScanOf } from "../../normalise/ember-observation.js";
import { eventIdsSha256 } from "../../normalise/events.js";
import { evidenceIndexOf } from "../../normalise/evidence.js";
import { sweepAdvisoryNotices } from "../../notify/advisory-notice.js";
import { recordNotice } from "../../notify/alert-publishes.js";
import {
  CaseNoticeWriterUnproved,
  caseNoticeIntentOf,
  sweepCaseNotices,
  writeCaseNoticeIntent,
} from "../../notify/case-outbox.js";
import { gateWebhook, withheldText } from "../../notify/deliver.js";
import { bookSha256, DeliveryRound, EMAIL_TARGET, freshBook } from "../../notify/delivery.js";
import { SEND_TEST_DRAFT } from "../../notify/destination.js";
import { caseDigestDraft, caseDigestDue, caseDigestFacts } from "../../notify/digest.js";
import { digestShape } from "../../notify/digest-shape.js";
import { firstNoticeCloser, firstNoticeStore, holdFirstNotice } from "../../notify/first-notices.js";
import { firstNoticeEndpoints, readNoticeSubscriptions } from "../../notify/notice-subscriptions.js";
import { runNotification } from "../../notify/push.js";
import { genesisReadbackMail, readbackDrafts } from "../../notify/readback.js";
import {
  SLACK_NOTICE_BUDGET_MS,
  sendSlackNotices,
  sendTestTargets,
  slackTargets,
  unstagedSlackChannels,
  unstagedStatement,
} from "../../notify/slack-webhook.js";
import { logLevelOverride } from "../../obs/env-guard.js";
import { errorInfo } from "../../obs/errors.js";
import type { ObsLog } from "../../obs/log.js";
import { heldOnBoard } from "../../policy/effective.js";
import type { EnrolmentAnchor, EnrolmentSet } from "../../policy/enrolments.js";
import { letterAssuranceOf } from "../../posture/assurance.js";
import { cellStatus, cellsOf, isGap, type PlannedCell, wantedReads } from "../../rules/coverage/cells.js";
import { RULEPACK_VERSION } from "../../rules/index.js";
import {
  coverageHash,
  degradingCodes,
  objectBytes,
  type PersistPlan,
  type PostResult,
  persistRun,
} from "../../state/index.js";
import { optionalWrite } from "../../state/optional-details.js";
import { sealRun } from "../../state/rc.js";
import { soundMarks } from "../../state/refused-report.js";
import { VERSION } from "../../version.js";
import { chatFrame, installSeal, type MailDraft, type MailFrame } from "../../witness/courier/mail.js";
import {
  type DeliveryStatement,
  deliveryTally,
  type MailMemory,
  type PriorRun,
  recoversKnownGap,
  recoveryMailDraft,
  repeatsKnownGap,
  runMailReasons,
  sendMail,
  sendWebhooks,
} from "../../witness/courier/run.js";
import {
  type CourierSigner,
  courierKeyId,
  courierPublicKeyPem,
  newDeliveryId,
  within,
} from "../../witness/courier/webhook.js";
import { hubStackOf } from "../agents/ports.js";
import { chainedBlock, chainedMemory, chainIntel } from "../agents/result.js";
import { canaryStrings } from "../analyse.js";
import { type AuthorityRun, authorityBlock, licenseBlock, runLicenseLines } from "../authority.js";
import { proveCaseNoticeWriter } from "../case-notice-writer.js";
import {
  iamWholeOf,
  logEntryRefusals,
  runArnIndex,
  runContainOf,
  targetChangesOf,
  writeRunContain,
} from "../case-targets.js";
import { eventWindowOf, plannedEventFamilies } from "../collect.js";
import { type Composition, compositionOf, degrade, instanceStore } from "../composition.js";
import { estateLedgerCounts, ledgerCounts } from "../digest.js";
import { worstState } from "../exit.js";
import { checkpointObjectsOf, fenced } from "../freeze.js";
import { RUN_ACTIVE_DEADLINE_MS } from "../gate.js";
import { logHold, READBACK_BUDGET_MS, readBackRecord } from "../ledger-readback.js";
import type { RunArtifacts, Stage } from "../lifecycle.js";
import {
  agentsSettingOf,
  agentsToday,
  caseIndexOf,
  currentPlansOf,
  fullSnapshotStoreOf,
  indexedHistories,
  responseModeOf,
  responseScanOf,
  snapshotPreviewsOf,
  writeAdvisorySnapshot,
  writeCaseIndex,
  writeLiveSnapshot,
} from "../live-snapshot.js";
import { obsBlock } from "../obs-block.js";
import { pagerPublishCommand } from "../pager-publish.js";
import { asksForPlan } from "../plan-proposals.js";
import { agentsLoggingFor, postureReadsOf } from "../posture-live.js";
import { livePostureFor, persistPosture } from "../posture-step.js";
import { recordedPqReadiness } from "../pq-readiness-record.js";
import {
  alarmWebhooks,
  allowedLinks,
  caseWebhookBody,
  courierRound,
  defendEnablesSince,
  gateRunNotification,
  jsonChannelIds,
  jsonWebhookTargets,
  landedSince,
  mailDeps,
  noticeTopicArn,
  notificationLinks,
  type ReadbackRound,
  type RunWebhookInput,
  raisedAlarms,
  runWebhookBody,
  type SlackRound,
  sendJsonWebhookTest,
  triggerFindings,
  WEBHOOK_BUDGET_MS,
  type WebhookRound,
  webhookLine,
  webhookTransport,
} from "../push.js";
import type { RunQuietRecord } from "../quiet.js";
import { recordRiskRanking } from "../risk-ranking.js";
import { writeRuleSummary, writeRulesUpgrade } from "../rule-summary.js";
import { scanReadPass } from "../scan-read.js";
import { pauseLines } from "../schedule.js";
import { standingInventory } from "../standing-inventory.js";
import { runTelemetry } from "../telemetry-record.js";
import { eventSourceOf, readsOf } from "../trail-source.js";
import { writeVulnInventory, writeVulnView } from "../vulns-view.js";
import {
  pageWatchWarning,
  watchAddressFingerprints,
  watchChannels,
  watchScopeWords,
  watchSigner,
} from "../watch-scope.js";
import {
  type CasesResult,
  casePublicationHeld,
  casesOf,
  chainFor,
  coverageOf,
  familiesOf,
  holdCasePublication,
  investigationOf,
  PLACEHOLDER_SHA,
  priorAgentsOf,
  recordedWatchOf,
  type StageDeps,
  setCases,
  ZERO_SHA,
} from "./common.js";
import { exportCommittedFindings, signedExportTargets } from "./exports/index.js";

const DELIVERY_WRITE_MS = 1_000;
// A second try in the same run waits out a short provider blip. With less left of the wall, the exports and the delivery
// receipt come first: a retry may take the wait, a whole Slack round and its storage calls.
const QUICK_RETRY_WAIT_MS = 5_000;
const QUICK_RETRY_FLOOR_MS = 30_000;
// What the retry leaves of the wall once it has waited: a step past its wall fails the post and the agents never start.
const QUICK_RETRY_LEAVES_MS = 15_000;
const QUICK_RETRY_MIN_MS = 2_000;
// Kept from a retry's time to write down what its last request did, once nothing more may be sent.
const QUICK_RETRY_SETTLE_MS = 1_000;

/** When a retry stops: past `until`, or once `signal` aborts, nothing is sent and a request in flight ends. */
interface SendLimit {
  readonly until: number;
  readonly signal: AbortSignal;
}

/** The cases this run decided closed, decided again or carried: any close, signed or quiet. */
export function closedCaseIds(cases: CasesResult | null): string[] {
  if (cases === null) return [];
  return [
    ...cases.cases.filter((r) => r.case.status === "closed").map((r) => r.case.case_id),
    ...(cases.carried ?? []).filter((x) => x.entry.status === "closed").map((x) => x.entry.case_id),
  ];
}

// Wanted cells (planned or receipted, EXCLUDED aside) that did not settle OK, from plan and receipts, never
// telemetry, so the book is the same with observability on or off.
function unreadScopesOf(planned: readonly PlannedCell[], receipts: readonly CollectorReceipt[]): number {
  const { ok, wanted } = wantedReads(cellsOf(planned, receipts));
  return wanted - ok;
}

// One key per read a run missed: which collector, where, how and why. A throttle's error codes vary from run to run, so a
// throttled read is known by its place alone. A gap the estate or a signed decision explains does not make a run partial.
function gapKeysOf(receipts: readonly CollectorReceipt[]): ReadonlySet<string> {
  return new Set(
    receipts.flatMap((r) => {
      const status = cellStatus(r);
      if (!isGap(status) || receiptExpected(r)) return [];
      const why =
        status === "STARVED" ? [] : [r.reason ?? "", ...new Set(r.errors.map((e) => `${e.api}:${e.code}`))].sort();
      return [JSON.stringify([r.collector, r.account, r.region ?? "", r.cluster ?? "", status, ...why])];
    }),
  );
}

// null with no store (never sent at risk of sending twice), no fold, a degraded fold, or no genesis.
function readbackRound(
  store: Composition["store"],
  fold: AuthorityRun | null,
  scope: { instance_id: InstanceId; profile: "full" | "log" },
  installed?: true,
): ReadbackRound | null {
  const state = fold?.state ?? null;
  const hash = state?.install?.genesis_hash;
  if (store === null || state === null || state.degraded !== null || typeof hash !== "string") return null;
  if (!/^[0-9a-f]{64}$/.test(hash)) return null;
  const mail = genesisReadbackMail(state, installed);
  if (mail === null) return null;
  const key = stateKeys.readbackSent(scope, hash);
  return {
    genesis_hash: hash,
    drafts: readbackDrafts(mail),
    sent: async () => (await scanReadPass("cases_and_render_state", () => store.getBytes(key))) !== null,
    mark: async () => {
      await store.putBytesOnce(key, objectBytes(JSON.stringify({ v: 1, genesis_hash: hash })), "application/json");
    },
  };
}

// Carried forward unchanged when unread: an empty anchor would let a deleted head read broken once and empty after,
// and an empty refusal list would let a record refused today verify tomorrow.
function manifestEnrolments(
  e: EnrolmentSet | null,
  anchor: EnrolmentAnchor | null,
): Pick<SnapshotManifest, "enrolments_head" | "enrolments_count" | "enrolments_head_hash" | "enrolments_refused"> {
  if (e === null) {
    return {
      enrolments_head: anchor?.head ?? null,
      enrolments_count: anchor?.count ?? 0,
      enrolments_head_hash: anchor?.hash ?? null,
      enrolments_refused: (anchor?.refused ?? [])
        .filter((r) => EnrolmentId.safeParse(r.id).success && /^[0-9a-f]{64}$/.test(r.body_hash))
        .slice(0, 2000),
    };
  }
  return {
    enrolments_head: e.head,
    enrolments_count: e.count,
    enrolments_head_hash: e.hash,
    enrolments_refused: e.refused.slice(0, 2000),
  };
}

// model/manifest.ts: every rule this install has ever evaluated.
export function rulesSeenFor(
  baseline: { rules_seen?: readonly string[] } | null,
  detection: { engine: { evaluated: readonly string[] } } | null,
  findings: readonly Finding[],
  board: readonly Finding[] = [],
): string[] {
  const seen = new Set<string>(baseline?.rules_seen ?? []);
  for (const id of detection?.engine.evaluated ?? []) seen.add(id);
  for (const f of findings) seen.add(f.rule_id);
  for (const f of board) seen.add(f.rule_id);
  return [...seen].sort();
}

function zeroDelta(): PolicyDeltaSummary {
  const none = { added: 0, removed: 0, changed: 0 };
  return { config_changed: false, suppressions: none, allowlists: none, demotes_critical: false };
}

// Step 10: state, post, ledger in the order, through state/persist.ts.
export function stage(deps: StageDeps = {}): Stage {
  return fenced(async (ctx, a) => {
    ctx.signal.throwIfAborted();
    const c = compositionOf(a);
    const plan = a.plan;
    const hub = a.hub;
    const store = c.store;
    const ledger = c.ledger;
    const baseline = c.baseline;
    if (plan === undefined || hub === undefined || store === null || ledger === null || baseline === null) {
      throw new Error("state layer missing before persist");
    }
    const config = ctx.run.config;
    const deliveries = new RunDeliveries();
    const recordDelivery = (statement: DeliveryStatement) => {
      if (statement.reason === "proxy_refused")
        ctx.log.warn("push.notify.undelivered", { destination: "webhook", reason: "PROXY_REFUSED" });
      deliveries.record(statement);
    };
    // Every message says which install sent it, and which account it is about when it names none itself.
    const mailFrame: MailFrame = {
      install_seal: installSeal(c.authority?.state.install?.genesis_hash),
      install_id: config.config.instance_id,
      account: hub.account,
      consoleHost: config.config.console?.enabled === true ? (config.config.console.hostname ?? null) : null,
    };
    // Derived once, when the first signed webhook needs it.
    let courier: Promise<CourierSigner | null> | undefined;
    const courierKey = () => {
      courier ??= (async () => (await deps.courierSigner?.(ctx, watchSigner(c.authority))) ?? null)().catch((e) => {
        ctx.log.warn("push.notify.undelivered", { destination: "courier_key", error: errorInfo(e) });
        return null;
      });
      return courier;
    };
    const inChat = (d: MailDraft) => chatFrame(d, mailFrame);
    const env = ctx.run.env;
    const network = deps.slackTransport ?? webhookTransport(env);
    const now = new Date(ctx.run.clock.now()).toISOString();
    const chain = chainFor(c, a, ctx.run.run_id);
    const families = familiesOf(plan, c.eventScopes, plannedEventFamilies(config, a.receipts));
    const coverage = coverageOf(
      plan,
      a.receipts,
      a.controls,
      now,
      families,
      baseline.manifest?.coverage.unwatched ?? null,
    );
    coverage.event_reads = readsOf(c);
    const window = eventWindowOf(c, now);
    const watching = recordedWatchOf(c, config.config.scan.profile, window.to);
    const model = c.model;
    const counts = c.digest?.counts ?? ledgerCounts(a.findings, c.lifecycle?.counts ?? null);
    const estateCounts = estateLedgerCounts(a.findings);
    const render = c.render;
    const priorPager = baseline.manifest?.pager_subscriptions;
    const pager = c.deadman?.pager_subscriptions;
    const retainedPager = pager ?? priorPager;
    const observedPager = new Set(pager);
    const pagerLoss = pager === undefined ? 0 : (priorPager ?? []).filter((id) => !observedPager.has(id)).length;
    // From the same DigestInput as the footer's links, so the doorbell and the document never point at different
    // places.
    const digestInput = c.digest ?? null;
    const digestSha = render === null ? sha256Hex("") : render.digest_sha256;
    // Budget breaches folded in: the record says what the exit code will say.
    const state = worstState(c.state, ctx.state);
    const { org } = plan;
    const standing =
      config.config.scan.profile === "full"
        ? standingInventory(c.authority?.state, org, a.evidence, c, coverage)
        : undefined;
    const manifest: SnapshotManifest = {
      ...(standing ? { standing } : {}),
      run_id: ctx.run.run_id,
      instance_id: config.config.instance_id,
      profile: config.config.scan.profile,
      started: ctx.run.started,
      finished: now,
      state,
      schema_version: SCHEMA_VERSION,
      rulepack_version: RULEPACK_VERSION,
      packs: config.policy.rules.packs,
      image_digest: c.imageDigest,
      // WARDEN_GIT_SHA and WARDEN_POLICY_GIT_SHA are retired.
      git_sha: PLACEHOLDER_SHA,
      policy_git_sha: PLACEHOLDER_SHA,
      config_hash: config.hashes.config_hash,
      suppressions_hash: config.hashes.suppressions_hash,
      allowlists_hash: config.hashes.allowlists_hash,
      fingerprint_key_id: c.policy.keyring.keyId,
      hub_session_name: hub.session_name,
      sts_region: hub.sts_region,
      ...(c.podName === null ? {} : { pod_name: c.podName }),
      ...(ctx.run.start_delay_s === undefined ? {} : { start_delay_s: ctx.run.start_delay_s }),
      ...(c.sinkDeps?.secret_fingerprints === undefined
        ? {}
        : { secrets_fingerprints: c.sinkDeps.secret_fingerprints }),
      ...(c.egressProbe === null ? {} : { egress_probe: c.egressProbe }),
      coverage,
      ...(pagerLoss > 0 ? { pager_subscriptions_lost: pagerLoss } : {}),
      ...(retainedPager === undefined ? {} : { pager_subscriptions: [...retainedPager] }),
      proxied_hosts: ctx.clients.requestHandler.proxiedHosts(),
      evidence_index: evidenceIndexOf(a.evidence),
      event_window: { from: window.from, to: window.to, reached_from_by_scope: window.reached },
      ...(watching === null ? {} : { watching_since: watching }),
      event_source: eventSourceOf(c.eventScopes),
      ...(c.stream ? { stream_lag_s: c.stream.result.lag.p99_s } : {}),
      event_count: a.events.length,
      event_ids_sha256: eventIdsSha256(a.events),
      aggregates_ref: store.aggregatesKey(),
      // the advisory knowledge the run matched against, or why it had none (src/run/vuln-chain.ts).
      ...(c.knowledge === null ? {} : { knowledge: c.knowledge.record }),
      baseline_run_id: baseline.run_id,
      baseline_status: baseline.status,
      rules_seen: rulesSeenFor(baseline.manifest, c.detection, a.findings, c.baselineBoard?.findings ?? []),
      ...(c.ruleStatus === null ? {} : { rules_status: c.ruleStatus.statuses }),
      // [H11]: the successor re-posts this NEW set once.
      repost_next: a.findings.some((f) => f.state === "NEW" && f.severity.assigned === "critical"),
      ...manifestEnrolments(c.enrolments, c.enrolmentsAnchor),
      // The runs this one chained past (state/manifest.ts): absent unless the ledger head was behind a manifest.
      ...(c.setAside.length === 0 ? {} : { set_aside: c.setAside }),
      prev_chain_hash: chain.prev_chain_hash,
      report_hash: chain.report_hash,
      chain_hash: chain.chain_hash,
    };
    const citedEids = new Set(a.findings.flatMap((f) => f.evidence.map((e) => e.ref)));
    // Records of the held full-run state a log run's check cites: written with this run's own, once each.
    const ownEids = new Set(a.evidence.map((r) => r.eid));
    const cited = [...a.evidence, ...(c.held?.evidence ?? []).filter((r) => !ownEids.has(r.eid))].filter((r) =>
      citedEids.has(r.eid),
    );
    const roll = c.roll;
    if (roll === null) throw new Error("aggregate roll missing before persist");
    const memory = chainedMemory(priorAgentsOf(c), ctx.run.run_id, ctx.run.started.slice(0, 10));
    // the per-run rule summary, written once beside the manifest and listed with it.
    const ruleSummaryObject = await writeRuleSummary(ctx, a);
    // the first run under this field table's upgrade of the written rules, written once and listed.
    const upgradeObject = await writeRulesUpgrade(ctx, a);
    // the run's case index, written once beside it and listed with it, so the next run's cases keep their ids.
    let decided = casesOf(c);
    const caseIndex = decided === null ? null : caseIndexOf(ctx.run.run_id, now as IsoDateTime, decided);
    if (caseIndex && decided) {
      // Retain this run's own index, but keep both the pointer and live views on the last
      // complete case list. The sealed flag also prevents a later run publishing it on recovery.
      if (caseIndex.prior_unread) holdCasePublication(c);
      decided = indexedHistories(decided, caseIndex);
      setCases(c, decided);
    }
    let caseIndexObject = caseIndex === null ? null : await writeCaseIndex(store, ctx.log, caseIndex);
    // An index over its size limit is never sent, so the store cannot say that it was lost.
    if (caseIndex !== null && caseIndexObject === null)
      store.runWrites.lose({ prefix: store.prefix, key: stateKeys.runCases(store.scope, ctx.run.run_id) });
    let caseIntentObject: Awaited<ReturnType<typeof writeCaseNoticeIntent>> | null = null;
    let casePlans: ReadonlyMap<string, PlanView> = new Map();
    if (
      caseIndex !== null &&
      decided !== null &&
      caseIndexObject !== null &&
      !caseIndexObject.refused &&
      caseIndex.cases.length > 0
    ) {
      try {
        const mode = responseModeOf(c.authority?.state ?? null);
        const nowMs = ctx.run.clock.now();
        const at = investigationOf(c)?.store.aws_now ?? caseIndex.at;
        const previews = mode === "watch" ? snapshotPreviewsOf(decided) : [];
        if (mode === "defend") {
          casePlans = await currentPlansOf(store, decided, {
            instance_id: config.config.instance_id,
            hub: a.hub?.account ?? null,
            now_ms: nowMs,
          }).catch((e) => {
            ctx.log.warn("console.read.failed", { read: "live_plans", error: errorInfo(e) });
            return new Map<string, PlanView>();
          });
        }
        const intent = caseNoticeIntentOf(
          config.config.instance_id,
          config.config.scan.profile,
          chain.report_hash,
          caseIndex,
          caseIndexObject.sha256,
          decided,
          (r) => {
            const plan = casePlans.get(r.case.case_id);
            return caseResponseOf({
              caseId: r.case.case_id,
              scan: responseScanOf(mode, at, r, decided),
              previews,
              plans: plan === undefined ? [] : [plan],
              request: r.plan_request !== null && asksForPlan(r.plan_request),
              now: nowMs,
            });
          },
          a.hub?.account,
        );
        caseIntentObject = await writeCaseNoticeIntent(store, intent);
      } catch (e) {
        // Keep the raw index as an orphan. Neither the sealed case transaction nor the console advances past it.
        caseIndexObject = null;
        ctx.log.error("cases.index_failed", { code: "CASE_NOTICE_INTENT_WRITE_FAILED", error: errorInfo(e) });
      }
    }
    // the Contain panel's facts beside the board, bound to it by its report hash, written once and listed.
    const containIndex = runArnIndex(c);
    const containEvents = investigationOf(c)?.store.events;
    const iamWhole = iamWholeOf(a.receipts);
    const containObject =
      containIndex === null || containEvents === undefined
        ? null
        : await writeRunContain(
            store,
            ctx.log,
            runContainOf(
              ctx.run.run_id,
              chain.report_hash,
              a.findings,
              containIndex,
              { get: (t: string) => containEvents.get(t as Tid) },
              new Map(cited.filter((r) => !ownEids.has(r.eid)).map((r) => [r.eid as string, r])),
              {
                carried: {
                  made: c.made,
                  contain: c.baselineShown?.contain ?? new Map(),
                  ...(c.baselineShown == null ? {} : { names: c.baselineShown.names }),
                },
                ...(config.config.scan.profile === "full" ? { fullIamWhole: iamWhole } : {}),
                changes: targetChangesOf({
                  events: containEvents.values(),
                  evidence: a.evidence,
                  handles: c.handles,
                  index: containIndex,
                  keyed: c.keyed,
                  iamWhole,
                }),
              },
            ),
          );
    if (containIndex !== null) logEntryRefusals(containIndex, ctx.log);
    // the run's vulnerability view, written once and listed with the rest.
    const vulnViewObject = await writeVulnView(ctx, a);
    // the inventory it matched, for the tick's re-match.
    const vulnInventoryObject = await writeVulnInventory(ctx, a);
    // (W18): the run's telemetry record, from its capture, clock, board and folds.
    const telemetry = runTelemetry(ctx, c, {
      manifest,
      findings: a.findings,
      families,
      unwatched: coverage.unwatched ?? null,
      newUnwatched: null,
      sealedAt: now,
      prevRc: c.heads?.head?.rc?.hash ?? null,
    });
    // the delivery round's block for the run record, set by the post below.
    let deliveryBlock: LedgerDelivery | undefined;
    const topic = noticeTopicArn(config.config.partition, ctx.run.home_region, hub.account);
    const noticeClient = () => ctx.clients.client("sns", { account: hub.account, region: ctx.run.home_region });
    const subscriptionPage = (next: string | undefined, signal: AbortSignal) =>
      scanReadPass("cases_and_render_state", () =>
        noticeClient().send(new ListSubscriptionsByTopicCommand({ TopicArn: topic, NextToken: next }), {
          abortSignal: signal,
        }),
      );
    // BOOTSTRAP proves the full profile has no prior ledger record. An unread ledger is insufficient evidence
    // to start a fresh retention window. A test can use an independent bucket fixture so it still verifies the
    // same commands without letting the fixture accept a put to the compliance-locked state bucket.
    const firstScan =
      config.config.scan.profile === "full" &&
      c.heads?.status === "BOOTSTRAP" &&
      instanceStore(c) !== null &&
      (config.installedScanner === true || deps.firstNoticeS3 !== undefined);
    const noticeQueue =
      firstScan && config.secrets
        ? firstNoticeStore(
            deps.firstNoticeS3?.(ctx, hub) ??
              ctx.clients.client("s3", { account: hub.account, region: ctx.run.home_region }),
            hub.account,
            config.config.instance_id,
            config.secrets,
          )
        : null;
    let noticeHeld = 0;
    const batch =
      noticeQueue &&
      firstNoticeCloser(noticeQueue, (e) =>
        ctx.log.warn("push.notify.undelivered", { destination: "email", error: errorInfo(e) }),
      );
    let subscriptions: ReturnType<typeof readNoticeSubscriptions> | undefined;
    let firstHub: ReturnType<typeof hubStackOf> | undefined;
    const holdIfUnconfirmed = async (subject: string, message: string, audience?: "owner") => {
      subscriptions ??= readNoticeSubscriptions(subscriptionPage, () => new Date(ctx.run.clock.now()).toISOString());
      if (!firstScan) return false;
      const hubFacts = () => (firstHub ??= hubStackOf(ctx, hub).catch(() => null));
      const owner = audience === "owner" ? (await hubFacts())?.parameters.OwnerEmail : undefined;
      if (
        (audience !== "owner" || owner) &&
        (await firstNoticeEndpoints(subscriptionPage, topic, owner).catch(() => [])).length > 0
      )
        return false;
      // The hub creates the original subscription. Its creation time is a conservative start for the SNS
      // confirmation window. If that time is unread, retention is still bounded from the first captured mail.
      try {
        if (noticeQueue === null) throw new Error("FIRST_NOTICE_STORE_UNAVAILABLE");
        await holdFirstNotice(
          noticeQueue,
          { subject, message, ...(audience === undefined ? {} : { audience }) },
          ctx.run.clock.now(),
          (await hubFacts())?.created?.getTime(),
        );
      } catch (e) {
        ctx.log.warn("push.notify.undelivered", { destination: "email", error: errorInfo(e) });
        throw e;
      }
      noticeHeld++;
      batch?.arm(ctx.deadline.remaining() - 2_000);
      return true;
    };
    const emberScan = emberScanOf(ctx, c, a.evidence);
    const plan10: PersistPlan = {
      ...(emberScan === undefined ? {} : { ember_scan: emberScan }),
      ...(telemetry === null ? {} : { obs: { telemetry, died_won: c.died?.won ?? [] } }),
      ...(memory === undefined ? {} : { agent_memory: memory }),
      early_objects: [
        ...checkpointObjectsOf(c),
        ...(c.learned === null ? [] : [c.learned.object]),
        ...(ruleSummaryObject === null ? [] : [ruleSummaryObject]),
        ...(upgradeObject === null ? [] : [upgradeObject]),
        ...(caseIndexObject === null || caseIndexObject.refused ? [] : [caseIndexObject]),
        ...(caseIntentObject === null ? [] : [caseIntentObject]),
        ...(containObject === null ? [] : [containObject]),
        ...(vulnViewObject === null ? [] : [vulnViewObject]),
        ...(vulnInventoryObject === null ? [] : [vulnInventoryObject]),
      ],
      snapshot: {
        schema_version: SCHEMA_VERSION,
        run_id: ctx.run.run_id,
        instance_id: config.config.instance_id,
        evidence: a.evidence,
        events: a.events,
      },
      board: {
        schema_version: SCHEMA_VERSION,
        run_id: ctx.run.run_id,
        instance_id: config.config.instance_id,
        report_hash: chain.report_hash,
        findings: a.findings,
        // run/quiet.ts: what each drafted change would quiet and what each held decision would have, for drafts and
        // offers.
        ...(c.quiet.asked.length === 0 ? {} : { measured: [...c.quiet.asked] }),
        ...boardHeld(c.quiet.held),
      },
      ...(roll.scoped_history ? { scoped_history: roll.scoped_history } : {}),
      aggregates: roll.aggregates,
      resolved_index: rollResolvedIndex(
        ctx.run.run_id,
        c.resolved,
        a.findings.flatMap((f) =>
          f.state === "RESOLVED" && f.resolved_at !== undefined
            ? [{ fingerprint: f.fingerprint, resolved_at: f.resolved_at }]
            : [],
        ),
        now,
        REOPEN_WINDOW_DAYS,
      ),
      // A verified bootstrap window can seed the next run. A gap leaves only this run's snapshot for recovery.
      ...(c.revocations === undefined || c.revocationGap
        ? {}
        : { revocations: rollRevocations(c.revocations, now, REOPEN_WINDOW_DAYS, a.events) }),
      evidence: cited,
      manifest,
      // The learn step's index binding joins the bindings carried forward: persist does not write it again.
      ...(c.trustedPrior === undefined && c.learned?.index_binding == null && c.vulnKnowledgeBinding === null
        ? {}
        : {
            trusted_prior: {
              ...(c.trustedPrior ?? {}),
              ...(c.learned?.index_binding == null ? {} : { excluded_index: c.learned.index_binding }),
              ...(c.vulnKnowledgeBinding === null ? {} : { vuln_knowledge: c.vulnKnowledgeBinding }),
            },
          }),
      digest_sha256: digestSha,
      ...(c.dashboard === null
        ? {}
        : {
            dashboard: {
              index: objectBytes(c.dashboard.pages.index),
              run: objectBytes(c.dashboard.pages.run),
              run_key: stateKeys.dashboardRun(
                { instance_id: config.config.instance_id, profile: config.config.scan.profile },
                ctx.run.run_id,
              ),
              summary: c.dashboard.summary,
              input: c.dashboard.input,
              seal_input:
                c.onlyReportRefused &&
                soundMarks([...c.notes, ...a.degraded_by].filter((mark) => mark !== "REDACTION_FAILURE")),
              ...(c.proposals === undefined
                ? {}
                : { proposals: c.proposals, proposalGeneration: config.config.authority.generation }),
              ...(c.dashboard.readManagement === undefined ? {} : { read_management: c.dashboard.readManagement }),
              ...(c.dashboard.accountReads === undefined ? {} : { account_reads: c.dashboard.accountReads }),
              set_aside: c.setAside,
            },
          }),
      // src/run/push.ts: every destination, each gated on the exact bytes; the console always present and sending
      // nothing.
      post: async (): Promise<PostResult> => {
        let noticePublished = 0;
        // Mail and authority notices first, on their own triggers, so an incomplete run on a quiet hour still mails. A
        // mail
        // that cannot go never fails the post.
        try {
          const fold = c.authority;
          const prior = c.heads?.head;
          // the assurance panel's facts, from this run's fold, for the console, the CLI and the letter's one line.
          // They only feed one line of the letter, so a failure here never holds the mail.
          let posture: Awaited<ReturnType<typeof persistPosture>> | null = null;
          try {
            const live = await livePostureFor({
              store: instanceStore(c),
              full: config.config.scan.profile === "full",
              reads: (readSensor) => postureReadsOf(ctx, c, a, readSensor ? deps.readFlowLogs : undefined),
              run_id: ctx.run.run_id,
              nowMs: ctx.run.clock.now(),
              log: ctx.log,
            });
            posture = await persistPosture({
              store: instanceStore(c),
              authority: fold,
              run_id: ctx.run.run_id,
              nowMs: ctx.run.clock.now(),
              live,
              ...(ctx.run.config.hosting === undefined ? {} : { hosting: ctx.run.config.hosting }),
              log: ctx.log,
            });
          } catch (e) {
            ctx.log.warn("push.notify.undelivered", { destination: "posture", error: errorInfo(e) });
          }
          const notices =
            fold === null || fold.state.degraded !== null || prior == null
              ? []
              : landedSince(fold.state.decisions, prior.authority?.head_seq);
          // The same notices to each signed Slack webhook, after the mail, within SLACK_NOTICE_BUDGET_MS. A Slack
          // failure is a
          // statement, never a failed run or a held mail. The letter goes to report channels that admit it.
          let slack: SlackRound | null = null;
          if (deps.slackWebhooks !== undefined) {
            try {
              let staged: readonly string[] = [];
              try {
                staged = await deps.slackWebhooks(ctx);
              } catch (e) {
                ctx.log.warn("push.notify.undelivered", { destination: "slack", error: errorInfo(e) });
              }
              const channels = watchChannels(fold);
              const targets = slackTargets(channels, staged);
              slack = {
                targets,
                unstaged: unstagedSlackChannels(channels, targets),
                letterTargets: slackTargets(
                  channels === null
                    ? null
                    : channels.filter((x) => x.role === "report" && (x.events === null || x.events.includes("letter"))),
                  staged,
                ),
                deps: () => ({
                  gate: { packs: config.policy.detectors.packs, canaries: canaryStrings(c) },
                  frame: inChat,
                  ...network,
                  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
                  release: VERSION,
                  now: () => ctx.run.clock.now(),
                  deadline: ctx.run.clock.now() + SLACK_NOTICE_BUDGET_MS,
                }),
              };
            } catch (e) {
              ctx.log.warn("push.notify.undelivered", { destination: "slack", error: errorInfo(e) });
            }
          }
          // the courier key, derived in the pod from the staged webhook_signing_key.
          const signer = await courierKey();
          let webhook: WebhookRound | null = null;
          const signedJson = jsonChannelIds(watchChannels(fold));
          if (signedJson.length > 0 && fold !== null) {
            let staged: readonly string[] = [];
            try {
              staged = deps.slackWebhooks === undefined ? [] : await deps.slackWebhooks(ctx);
            } catch (e) {
              ctx.log.warn("push.notify.undelivered", { destination: "webhook", error: errorInfo(e) });
            }
            const key = signer;
            const targets = key === null ? [] : jsonWebhookTargets(watchChannels(fold), staged);
            const input: RunWebhookInput | null =
              key === null
                ? null
                : {
                    run_id: ctx.run.run_id,
                    profile: config.config.scan.profile,
                    state,
                    finished: now,
                    counts: estateCounts,
                    chain_hash: chain.chain_hash,
                    license: licenseBlock(fold).state,
                    open_alarms: raisedAlarms(triggerFindings(a.findings)).length,
                    spki: key.spki,
                  };
            // One deadline for the round and a Send test after it.
            let deadline: number | undefined;
            webhook = {
              targets,
              unstaged: signedJson.filter((id) => !targets.some((t) => t.target_id === id)),
              body: (target_id, delivery_id) => (input === null ? null : runWebhookBody(input, target_id, delivery_id)),
              deps: () => {
                deadline ??= ctx.run.clock.now() + WEBHOOK_BUDGET_MS;
                return {
                  signer: key as CourierSigner,
                  release: VERSION,
                  now: () => ctx.run.clock.now(),
                  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
                  deadline,
                  ...network,
                  gate: (body) =>
                    gateWebhook(body, {
                      packs: config.policy.detectors.packs,
                      canaries: canaryStrings(c),
                      allowed_links: [],
                    }),
                  withheld: (codes) => withheldText(ctx.run.run_id, codes),
                };
              },
            };
          }
          // one delivery round over the book the scope step read.
          const book = c.delivery ?? freshBook(ctx.run.clock.now(), prior?.delivery);
          // Read before the round takes the queue and adds its own sends.
          const mailed: MailMemory = {
            history: [...(book.targets[EMAIL_TARGET]?.history ?? [])],
            waiting: book.pending.some((p) => p.route === "email" && p.message === "run"),
          };
          const round = new DeliveryRound(book, ctx.run.clock.now(), recordDelivery);
          const before: PriorRun | null =
            prior == null
              ? null
              : {
                  state: prior.state,
                  finished: prior.finished,
                  gaps:
                    baseline.manifest?.run_id === prior.run_id ? gapKeysOf(baseline.manifest.coverage.receipts) : null,
                };
          const watchReduced = pageWatchWarning(fold?.watch);
          const triggers = triggerFindings(a.findings);
          const otherwiseQuiet = pagerLoss === 0 && !watchReduced && runMailReasons("COMPLETE", triggers).length === 0;
          const quietRepeat =
            otherwiseQuiet &&
            repeatsKnownGap({ state, finished: now, gaps: gapKeysOf(coverage.receipts) }, before, mailed);
          const fullOpen = config.config.scan.profile === "log" && c.fullHead != null ? c.fullHead.counts : null;
          const mailCounts =
            fullOpen === null
              ? estateCounts
              : {
                  ...estateCounts,
                  open_critical: Math.max(estateCounts.open_critical, fullOpen.open_critical),
                  open_high: Math.max(estateCounts.open_high, fullOpen.open_high),
                };
          const mail: Parameters<typeof courierRound>[0]["mail"] = {
            profile: config.config.scan.profile,
            // With no other trigger, this state only decides that no run mail goes. It is never printed.
            state: quietRepeat ? "COMPLETE" : state,
            finished: now,
            counts: mailCounts,
            findings: triggers,
            pagerLoss,
            license: [...runLicenseLines(fold), ...watchScopeWords(fold?.watch, true)],
            ...(watchReduced ? { watchReduced: true } : {}),
            // A pause in force during this run or since the previous start goes in the run mail; every pause of the
            // day in the letter.
            pause: pauseLines(
              fold?.state ?? null,
              prior == null ? null : Date.parse(prior.started),
              ctx.run.clock.now(),
            ),
            // the ledger records the scope step read; the letter takes each chain head's seal from these.
            letterSealed: c.chainRecords,
            letterPause: pauseLines(
              fold?.state ?? null,
              Date.parse(c.delivery?.tally.since ?? now),
              ctx.run.clock.now(),
            ),
            notices,
            defendEnables:
              fold === null || fold.state.degraded !== null || prior == null
                ? []
                : defendEnablesSince(fold.state.defend.pending, prior.authority?.head_seq),
            frame: mailFrame,
            gate: { packs: config.policy.detectors.packs, canaries: canaryStrings(c) },
            topic: {
              topicArn: topic,
              hold: holdIfUnconfirmed,
              // A notice for the owner says so in an attribute. No address filters on it.
              publish: async (TopicArn, Subject, Message, audience) => {
                await subscriptions;
                const published = await noticeClient().send(
                  pagerPublishCommand({
                    TopicArn,
                    Subject,
                    Message,
                    ...(audience === undefined
                      ? {}
                      : { MessageAttributes: { audience: { DataType: "String", StringValue: audience } } }),
                  }),
                );
                if (!published.MessageId) throw new Error("Provider did not return a message ID");
                noticePublished++;
                await recordNotice(store, ctx.run.clock.now(), "run", published.MessageId).catch((e) =>
                  ctx.log.warn("push.notify.undelivered", { destination: "email", error: errorInfo(e) }),
                );
              },
            },
            log: ctx.log,
          };
          await courierRound({
            round,
            tally: {
              profile: config.config.scan.profile,
              state,
              counts: estateCounts,
              landed: notices.map((n) => ({ kind: n.kind, keepers: n.keepers })),
              // the scopes this run wanted and did not read, from its plan and receipts.
              unread_scopes: unreadScopesOf(plan.cells, coverage.receipts),
            },
            mail,
            slack,
            assurance: posture === null ? null : letterAssuranceOf(posture),
            webhook,
            readback: readbackRound(
              instanceStore(c),
              fold,
              {
                instance_id: config.config.instance_id,
                profile: config.config.scan.profile,
              },
              config.installedScanner,
            ),
            log: ctx.log,
          });
          if (otherwiseQuiet && recoversKnownGap({ state, finished: now }, before, mailed)) {
            const draft = recoveryMailDraft(config.config.scan.profile, now);
            const sent = await sendMail(draft, "run", now, mailDeps(mail));
            round.record(sent, { route: "email", draft, finished: now });
            ctx.log.info("push.mail", { ...deliveryTally([sent]).email });
          }
          // Send test.
          const testChannel = ctx.run.send_test;
          if (testChannel !== undefined && webhook !== null && fold !== null && signedJson.includes(testChannel)) {
            try {
              const sent = await sendJsonWebhookTest(webhook, testChannel, watchAddressFingerprints(fold));
              for (const st of sent) round.record(st, null);
              ctx.log.info("push.webhook", { ...deliveryTally(sent).webhook });
            } catch (e) {
              ctx.log.warn("push.notify.undelivered", { destination: "webhook", error: errorInfo(e) });
            }
          } else if (testChannel !== undefined && deps.slackWebhooks !== undefined && fold !== null) {
            try {
              const channels = watchChannels(fold);
              let staged: readonly string[] = [];
              try {
                staged = await deps.slackWebhooks(ctx);
              } catch (e) {
                ctx.log.warn("push.notify.undelivered", { destination: "slack", error: errorInfo(e) });
              }
              const targets = sendTestTargets(channels, watchAddressFingerprints(fold), staged, testChannel);
              const signed = (channels ?? []).some(
                (x) =>
                  x.channel_id === testChannel && x.kind === "webhook" && x.format === "chat" && x.role !== "notice",
              );
              const sent =
                targets.length > 0
                  ? await sendSlackNotices(targets, [SEND_TEST_DRAFT], {
                      gate: { packs: config.policy.detectors.packs, canaries: canaryStrings(c) },
                      frame: inChat,
                      ...network,
                      sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
                      release: VERSION,
                      now: () => ctx.run.clock.now(),
                      deadline: ctx.run.clock.now() + SLACK_NOTICE_BUDGET_MS,
                    })
                  : signed
                    ? [unstagedStatement(testChannel, "notice")]
                    : [];
              for (const st of sent) round.record(st, null);
              if (sent.length === 0) ctx.log.warn("push.notify.undelivered", { destination: "slack_test" });
              else ctx.log.info("push.slack", { ...deliveryTally(sent).webhook });
            } catch (e) {
              ctx.log.warn("push.notify.undelivered", { destination: "slack", error: errorInfo(e) });
            }
          }
          deliveryBlock = round.block();
          const inst = instanceStore(c);
          if (inst !== null) {
            try {
              const bookBytes = objectBytes(JSON.stringify(round.book));
              await inst.putBytes(
                stateKeys.delivery({ instance_id: config.config.instance_id, profile: config.config.scan.profile }),
                bookBytes,
                "application/json",
              );
              // Only a book that was written is vouched for: the next run trusts no other bytes.
              deliveryBlock = { ...deliveryBlock, book_sha256: bookSha256(bookBytes) };
            } catch (e) {
              ctx.log.warn("push.notify.undelivered", { destination: "delivery_book", error: errorInfo(e) });
            }
            // the courier key's public half, where the webhook verification guide tells a receiver to find it.
            if (signer !== null) {
              try {
                const scope = { instance_id: config.config.instance_id, profile: config.config.scan.profile };
                const file = { v: 1, key_id: courierKeyId(signer.spki), public_key: courierPublicKeyPem(signer.spki) };
                await inst.putBytes(stateKeys.courierKey(scope), objectBytes(JSON.stringify(file)), "application/json");
              } catch (e) {
                ctx.log.warn("push.notify.undelivered", { destination: "courier_key", error: errorInfo(e) });
              }
            }
          }
        } catch (e) {
          ctx.log.warn("push.notify.undelivered", { destination: "email", error: errorInfo(e) });
        }
        const noticeSubscriptions = await subscriptions;
        // Only the full scan whose held state this change check actually read (src/run/steps/rules.ts): a head it could
        // not read is no baseline, and the run page would otherwise name it as one.
        const head =
          config.config.scan.profile === "log" && c.held?.status === "read" && c.held.run_id === c.fullHead?.run_id
            ? c.fullHead
            : null;
        const recorded = {
          ...(noticePublished === 0 ? {} : { notice_published: noticePublished }),
          ...(noticeHeld === 0 ? {} : { notice_held: noticeHeld }),
          ...(noticeSubscriptions === undefined ? {} : { notice_subscriptions: noticeSubscriptions }),
          ...(head == null ? {} : { full_baseline: { run_id: head.run_id, started: head.started } }),
        };
        if (render === null || digestInput === null)
          return { push_status: "NO_DIGEST", attempts: 1, payloads: 0, ...recorded };
        if (render.messages.length === 0) return { push_status: "NO_DIGEST", attempts: 1, payloads: 0, ...recorded };
        // Quieter posting (signed digest.quiet_posts, always for `log`): a run with nothing to itemise is written, not
        // posted.
        if (
          (render.layout === "quiet" || render.layout === "coverage") &&
          !digestShape(config, c.authority?.state ?? null, ctx.run.clock.now()).post_quiet
        ) {
          ctx.log.info("push.quiet", { layout: render.layout });
          return { push_status: NOT_PUSHED, attempts: 0, payloads: 0, ...recorded };
        }
        const outcome = await gateRunNotification({
          log: ctx.log,
          notification: runNotification({
            run_id: ctx.run.run_id,
            state,
            counts: estateCounts,
            links: notificationLinks(digestInput),
            // One fixed-word line for an invalid license; a pause since the previous start says who paused and until
            // when.
            lines: [
              ...runLicenseLines(c.authority),
              ...pauseLines(
                c.authority?.state ?? null,
                c.heads?.head == null ? null : Date.parse(c.heads.head.started),
                ctx.run.clock.now(),
              ),
            ],
          }),
          gate: {
            packs: config.policy.detectors.packs,
            canaries: canaryStrings(c),
            allowed_links: allowedLinks(digestInput),
          },
        });
        return { ...outcome.post, ...recorded };
      },
      // The record, then its seal (src/state/rc.ts).
      ledgerRecord: (post, _postedAt, objects, written): RunLedgerRecord =>
        sealRun(
          RunLedgerRecord.parse({
            run_id: ctx.run.run_id,
            instance_id: config.config.instance_id,
            profile: config.config.scan.profile,
            state,
            started: ctx.run.started,
            finished: now,
            image_digest: manifest.image_digest,
            git_sha: manifest.git_sha,
            policy_git_sha: manifest.policy_git_sha,
            rulepack_version: manifest.rulepack_version,
            packs: manifest.packs,
            config_hash: manifest.config_hash,
            suppressions_hash: manifest.suppressions_hash,
            allowlists_hash: manifest.allowlists_hash,
            policy_delta_summary: c.policyDelta ?? zeroDelta(),
            // selfcheck/* (M2) fills these; until then the ledger carries the zero hash, never a guess.
            policy_fingerprints: {
              hub_policy: ZERO_SHA,
              spoke_policies: {},
              boundary: ZERO_SHA,
              clusterrole: ZERO_SHA,
              netpol: ZERO_SHA,
              vap: ZERO_SHA,
              proxy_allowlists: { aws: ZERO_SHA, ext: ZERO_SHA },
              sm_resource_policies: {},
              vpce_policies: {},
            },
            coverage_hash: coverageHash(coverage),
            controls: coverage.controls,
            baseline_status: baseline.status,
            report_hash: chain.report_hash,
            prev_chain_hash: chain.prev_chain_hash,
            chain_hash: chain.chain_hash,
            llm: {
              calls: model?.calls ?? [],
              usd_total: model?.usd_total ?? 0,
              ...(model === null || model === undefined
                ? {}
                : {
                    outcome: {
                      status: model.status,
                      ...(model.code === undefined ? {} : { code: model.code }),
                      violations: model.violations.slice(0, 8).map((v) => ({
                        gate: v.gate,
                        code: v.code,
                        ...(v.detail === undefined ? {} : { detail: v.detail.slice(0, 120) }),
                      })),
                    },
                  }),
            },
            redaction_stats: {},
            canary: model?.canary ?? { seeded: 0, hit: 0 },
            // What later runs derive the trip and spend from; the previous run's agents (run after its record) are
            // chained here.
            intel: chainIntel(
              intelBlockOf(config.installedScanner ? null : pricesOrNull(ctx.log), model ?? null),
              priorAgentsOf(c),
            ),
            ...(chainedBlock(priorAgentsOf(c)) === undefined ? {} : { agents: chainedBlock(priorAgentsOf(c)) }),
            verifier: model?.verifier ?? { seeded_false: 0, refuted: 0 },
            ip_ranges_sync_token: c.ipRanges.sync_token,
            threat_feeds_written: c.threatFeeds.written,
            ...(c.asn === null ? {} : { asn_table_built: c.asn.header.built }),
            counts,
            render: {
              demoted: render?.demoted.length ?? 0,
              dropped_overflow: render?.dropped_overflow ?? 0,
              dropped_critical: render?.dropped_critical ?? 0,
              replies_expected: render?.thread.replies.length ?? 0,
              refused_replies: render?.refused_replies ?? 0,
            },
            digest_sha256: digestSha,
            push_status: post.push_status,
            // Which destinations this install has and what each of them did.
            ...(post.push === undefined ? {} : { push: post.push }),
            // each delivery target's history after this run's round.
            ...(deliveryBlock === undefined ? {} : { delivery: deliveryBlock }),
            // the scope step's authority fold and the license it held.
            ...(c.authority === null
              ? {}
              : {
                  authority: authorityBlock(c.authority, config.config.authority.generation),
                  license: licenseBlock(c.authority),
                }),
            // The observability block (.1): the telemetry record's receipts, verdict and object sha256.
            obs: obsBlock({ findings: a.findings, telemetry, written, logOverride: logLevelOverride(env) }),
            // the Defend block, while Defend is on: the undo ledger's head and the verifier's tick age.
            ...(c.defend?.anchor == null ? {} : { defend: c.defend.anchor }),
            ...(c.defend?.creatorHistoryGap ? { creator_history_gap: true } : {}),
            // the same knowledge record the manifest carries.
            ...(c.knowledge === null ? {} : { knowledge: c.knowledge.record }),
          }),
          objects,
          c.heads?.head?.rc ?? null,
        ),
    };
    let resolveCommit: (() => void) | undefined;
    const outcome = await persistRun(
      {
        store,
        ledger,
        log: ctx.log,
        clock: () => new Date(ctx.run.clock.now()),
        signal: ctx.signal,
        onCommitStart: () => {
          a.committing = true;
          a.commitSettled = new Promise<void>((resolve) => {
            resolveCommit = resolve;
          });
        },
        onCommitted: ({ manifest: committedManifest, ledger: committedLedger }) => {
          a.committed = true;
          a.committed_state = committedLedger.state;
          a.manifest = committedManifest;
          a.ledger = committedLedger;
        },
        onCommitEnd: () => {
          a.committing = false;
          resolveCommit?.();
        },
      },
      plan10,
    );
    c.persist = outcome;
    a.manifest = manifest;
    // The immutable case index and notice intent share one run seal. A raw index left before that seal cannot
    // advance the case pointer or authorize a notice.
    const landed = (step: keyof typeof outcome.steps) =>
      outcome.steps[step] === "DONE" || outcome.steps[step] === "IDEMPOTENT";
    a.committed = landed("manifest") && landed("ledger");
    if (a.committed && outcome.ledger_record !== null) a.committed_state = outcome.ledger_record.state;
    a.push_status = outcome.post.push_status;
    if (outcome.ledger_record !== null) a.ledger = outcome.ledger_record;
    if (ctx.signal.aborted) {
      if (decided !== null) holdCasePublication(c);
      await batch?.close();
      const note: Token = outcome.codes[0] ?? "posted";
      if (outcome.post_failed) {
        degrade(c, "FAILED_POST", "FAILED_POST");
        return { state: "FAILED_POST", note: "FAILED_POST" };
      }
      if (outcome.degraded) {
        const cause: Token = degradingCodes(outcome.codes)[0] ?? note;
        degrade(c, "DEGRADED", cause);
        return { state: "DEGRADED", note: cause };
      }
      return { note };
    }
    const exportTargets = signedExportTargets(c.authority);
    const sealed =
      state !== "FAILED" &&
      landed("objects") &&
      landed("ledger") &&
      outcome.ledger_record?.report_hash === chain.report_hash;
    const commitPossible = sealed && caseIndexObject !== null && !caseIndexObject.refused;
    const exportPossible =
      sealed &&
      exportTargets.length > 0 &&
      a.committed &&
      landed("findings") &&
      outcome.steps.ledger === "DONE" &&
      outcome.ledger_record?.state !== "FAILED";
    // Read the first ingested record. A nominal PutLogEvents success can still leave no readable record, and CloudWatch
    // Logs may not show a record it accepted for a moment: the read is tried again for a bounded time, and a hold is
    // logged with its reason. A later run publishes the pointer a held run left (src/run/case-publication.ts).
    const readback =
      commitPossible || exportPossible
        ? await readBackRecord(
            () => scanReadPass("cases_and_render_state", () => ledger.readStream(ctx.run.run_id)),
            outcome.ledger_record?.rc?.hash,
            ctx.run.clock,
            deps.readbackBudgetMs ?? READBACK_BUDGET_MS,
            (e) => ctx.log.debug("cases.readback_failed", { error: errorInfo(e) }),
          )
        : null;
    const committed = commitPossible && readback?.kind === "committed";
    if (ctx.signal.aborted) {
      if (decided !== null && !committed) holdCasePublication(c);
      await batch?.close();
      return { note: outcome.codes[0] ?? "posted" };
    }
    if (decided !== null && !committed) logHold(ctx.log, readback ?? { kind: "not_written" });
    if (committed && caseIndexObject !== null && !casePublicationHeld(c)) {
      try {
        await store.putCasesCurrent({ v: 1, run_id: ctx.run.run_id, sha256: caseIndexObject.sha256 });
      } catch (e) {
        ctx.log.error("cases.index_failed", { code: "CASES_POINTER_WRITE_FAILED", error: errorInfo(e) });
        holdCasePublication(c);
      }
      if (ctx.signal.aborted) {
        await batch?.close();
        return { note: outcome.codes[0] ?? "posted" };
      }
      if (decided !== null && caseIndex !== null && !casePublicationHeld(c)) {
        const rankingInputsSaved =
          landed("manifest") && landed("snapshot") && landed("findings") && landed("evidence") && landed("dashboard");
        const risks = rankingInputsSaved ? recordRiskRanking(a, decided, caseIndex, cited) : undefined;
        await writeCodeSnapshot(ctx, c, a, decided, casePlans, risks);
      }
    } else if (decided !== null) holdCasePublication(c);

    // Case alerts, the hourly digest and the advisory notices each fail alone: one that is held never stops the others.
    const undelivered = (destination: "case_outbox" | "case_digest" | "advisory_notice", e: unknown) =>
      ctx.log.warn("push.notify.undelivered", {
        destination,
        ...(e instanceof CaseNoticeWriterUnproved ? { reason: "CASE_NOTICE_WRITER_UNPROVED" } : {}),
        error: errorInfo(e),
      });
    const topicArn = noticeTopicArn(config.config.partition, ctx.run.home_region, hub.account);
    const caseMail = (singleAttempt: boolean, scanEnd = false, limit?: SendLimit) =>
      mailDeps({
        frame: mailFrame,
        gate: { packs: config.policy.detectors.packs, canaries: canaryStrings(c) },
        topic: {
          topicArn,
          ...(scanEnd ? { hold: holdIfUnconfirmed } : {}),
          publish: async (TopicArn, Subject, Message) => {
            const sns = ctx.clients.client(
              "sns",
              { account: hub.account, region: ctx.run.home_region },
              singleAttempt ? { singleAttempt: true } : undefined,
            );
            // The reads before a digest may have used up its time.
            if (limit !== undefined && (limit.signal.aborted || ctx.run.clock.now() >= limit.until))
              throw new Error("Out of time to publish");
            const command = pagerPublishCommand({ TopicArn, Subject, Message });
            const result = await (limit === undefined
              ? sns.send(command)
              : sns.send(command, { abortSignal: limit.signal }));
            if (!result.MessageId) throw new Error("Provider did not return a message ID");
            await recordNotice(store, ctx.run.clock.now(), "case", result.MessageId).catch((e) =>
              ctx.log.warn("push.notify.undelivered", { destination: "email", error: errorInfo(e) }),
            );
          },
        },
      });
    // A sweep can recover earlier commits even if this run could not commit. Case notices use the existing topic
    // and gate. A provider acknowledgement is deliberately separate from the ordinary run mail delivery book.
    let sweep: ((retry?: SendLimit & { retryFailedSince: number }) => Promise<void>) | undefined;
    const sweepStarted = ctx.run.clock.now();
    let failedFirst = 0;
    try {
      const legacySlackPending = c.delivery?.pending.some((p) => p.route === "slack" && p.message === "notice");
      const ownership = () => (legacySlackPending ? Promise.resolve(false) : proveCaseNoticeWriter(ctx, c, deps));
      const owned = await ownership();
      if (!owned && (caseIntentObject !== null || decided?.notices.length))
        ctx.log.warn("push.notify.undelivered", { destination: "case_outbox", reason: "CASE_NOTICE_WRITER_UNPROVED" });
      const channels = watchChannels(c.authority);
      const alarms = alarmWebhooks(channels);
      const signed = channels?.filter(
        (x) => alarms.includes(x) || (x.kind === "webhook" && x.format === "chat" && x.role !== "notice"),
      );
      let staged: readonly string[] = [];
      if (owned && signed?.length && deps.slackWebhooks !== undefined) {
        try {
          staged = await deps.slackWebhooks(ctx);
        } catch (e) {
          ctx.log.warn("push.notify.undelivered", { destination: "slack", error: errorInfo(e) });
        }
      }
      const key = owned && alarms.length > 0 ? await courierKey() : null;
      const hooks: NonNullable<Parameters<typeof sweepCaseNotices>[0]["slack"]>["hooks"] =
        key === null
          ? undefined
          : {
              targets: jsonWebhookTargets(alarms, staged),
              send: async (target, entry, draft, fixed, deadline, signal) => {
                const id = newDeliveryId();
                const input = { entry, draft, account: hub.account, spki: key.spki };
                const [statement] = await sendWebhooks(
                  [target],
                  caseWebhookBody(input, target.target_id, id),
                  "notice",
                  {
                    ...network,
                    signer: key,
                    release: VERSION,
                    now: () => ctx.run.clock.now(),
                    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
                    deadline,
                    ...(signal === undefined ? {} : { signal }),
                    // The alert's own tries are the retries, so one try is one request.
                    singleAttempt: true,
                    newId: () => id,
                    gate: (body) =>
                      gateWebhook(body, {
                        packs: config.policy.detectors.packs,
                        canaries: canaryStrings(c),
                        allowed_links: [],
                      }),
                    withheld: () => webhookLine(fixed, hub.account),
                  },
                );
                if (statement === undefined) throw new Error("A webhook send left no statement");
                // The run's receipt files a signed webhook's sends under the run report's kind.
                recordDelivery({ ...statement, message: "run" });
                return statement;
              },
            };
      sweep = async (retry) => {
        await sweepCaseNotices({
          store: instanceStore(c) ?? store.withProfile("full"),
          ledger,
          now: () => ctx.run.clock.now(),
          mail: caseMail(true, false, retry),
          onShed: (count) =>
            ctx.log.warn("push.notify.undelivered", {
              destination: "case_outbox",
              reason: "CASE_ALERT_RECORD_FULL",
              count,
            }),
          onFailedFirst: () => {
            failedFirst++;
          },
          // The first sweep may have ended because the proof failed, so a second one takes its own.
          owned: retry === undefined ? owned : await ownership(),
          stillOwned: ownership,
          activeRunMs: RUN_ACTIVE_DEADLINE_MS,
          ...(deps.slackWebhooks === undefined
            ? {}
            : {
                slack: {
                  signed: channels === null ? null : (signed ?? []).map(({ channel_id, fp }) => ({ channel_id, fp })),
                  staged: slackTargets(channels, staged),
                  record: recordDelivery,
                  deps: {
                    gate: { packs: config.policy.detectors.packs, canaries: canaryStrings(c) },
                    frame: inChat,
                    ...network,
                    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
                    release: VERSION,
                  },
                  budgetMs: SLACK_NOTICE_BUDGET_MS,
                  ...(hooks === undefined ? {} : { hooks }),
                },
              }),
          ...(committed && caseIntentObject !== null
            ? { current: { run_id: ctx.run.run_id, profile: config.config.scan.profile } }
            : {}),
          ...retry,
        });
      };
      await sweep();
    } catch (e) {
      undelivered("case_outbox", e);
    }
    // True when a digest was due and its publish failed, which a second try can mend. A digest that could not be built,
    // or that its queue would not hold, would fail the same way again. A held digest waits in that queue.
    const sendDigest = async (limit?: SendLimit): Promise<boolean> => {
      try {
        if (!committed || decided === null || casePublicationHeld(c)) return false;
        const hourly = caseDigestDue(now, c.heads?.head?.finished ?? null)
          ? caseDigestFacts({
              since: new Date(Date.parse(now) - 3_600_000).toISOString(),
              cases: decided.cases,
              findings: a.findings,
              plans_waiting: null,
              keeper_tasks: null,
              holds_expiring_12h: null,
            })
          : null;
        const digest = caseDigestDraft(hourly, {
          count: decided.new_suspected ?? 0,
          profile: config.config.scan.profile,
          finished: now,
        });
        if (digest === null) return false;
        const sent = await sendMail(digest, "notice", null, caseMail(false, true, limit));
        if (sent.outcome !== "failed") return false;
        const published = sent.attempts > 0;
        ctx.log.warn("push.notify.undelivered", {
          destination: "case_digest",
          ...(published ? {} : { reason: "FIRST_NOTICE_HOLD_FAILED" }),
        });
        return published;
      } catch (e) {
        undelivered("case_digest", e);
        return false;
      }
    };
    const digestFailed = await sendDigest();
    // One more try in this run for what just failed, so a short fault at the provider does not hold an alert until the
    // next scan. It comes before the advisory notices, which never go ahead of a case alert.
    if ((failedFirst > 0 || digestFailed) && !ctx.signal.aborted && ctx.deadline.remaining() > QUICK_RETRY_FLOOR_MS) {
      await ctx.run.clock.sleep(QUICK_RETRY_WAIT_MS);
      // The wait, and then each retry, may have used more of the wall than planned, so what is left is read again. The
      // sends stop first, and the rest of the time goes to writing down what they did.
      const inTime = async (
        destination: "case_outbox" | "case_digest",
        work: (limit: SendLimit) => Promise<unknown>,
      ) => {
        const ms = ctx.deadline.remaining() - QUICK_RETRY_LEAVES_MS;
        const sendMs = ms - QUICK_RETRY_SETTLE_MS;
        if (ctx.signal.aborted || sendMs < QUICK_RETRY_MIN_MS) return;
        const stop = new AbortController();
        const timer = setTimeout(() => stop.abort(), sendMs);
        const signal = AbortSignal.any([ctx.signal, stop.signal]);
        try {
          await within(work({ until: ctx.run.clock.now() + sendMs, signal }), ms);
        } catch (e) {
          undelivered(destination, e);
        } finally {
          clearTimeout(timer);
          stop.abort();
        }
      };
      if (failedFirst > 0)
        await inTime("case_outbox", async (limit) => sweep?.({ ...limit, retryFailedSince: sweepStarted }));
      if (digestFailed) await inTime("case_digest", sendDigest);
    }
    try {
      if (committed && decided !== null && !casePublicationHeld(c) && ctx.deadline.remaining() > 0) {
        const advisory = decided.decideAdvisory?.(ctx) ?? [];
        if (advisory.length > 0) {
          await store.putJsonOnce(
            CaseIndex,
            stateKeys.runAdvisoryCases(store.scope, ctx.run.run_id),
            caseIndexOf(ctx.run.run_id, now as IsoDateTime, { cases: advisory, notices: [] }),
          );
          const inv = investigationOf(c);
          if (inv !== null) {
            await writeAdvisorySnapshot(store.withProfile("full"), ctx.run.run_id, advisory, inv.store, c.handles);
          }
          setCases(c, { ...decided, advisory });
        }
        if (!firstScan && (!config.installedScanner || signedModelRuleDeclared(c.authority?.state))) {
          await sweepAdvisoryNotices({
            store: instanceStore(c) ?? store.withProfile("full"),
            run: ctx.run.run_id,
            now: ctx.run.clock.now(),
            cases: advisory,
            mail: caseMail(true),
          });
        }
      }
    } catch (e) {
      undelivered("advisory_notice", e);
    }

    // The case digest can only be built after the case commit. Keep the queue open until that publisher has
    // also had its chance, so a confirmation during this post cannot erase a batch that is still growing.
    await batch?.close();

    const exports = await exportCommittedFindings(
      ctx,
      c.authority,
      {
        committed: exportPossible && readback?.kind === "committed",
        targets: exportTargets,
        findings: plan10.board.findings,
        scope: {
          partition: config.config.partition,
          region: ctx.run.home_region,
          hub: hub.account,
          instance: config.config.instance_id,
          run: ctx.run.run_id,
          at: now,
          keyed: c.keyed,
        },
      },
      deps.exportPorts,
    );
    for (const row of exports) {
      const { sink, format, outcome, sent, refused, unconfirmed, skipped, reason } = row;
      const slot = Number(row.target_id.slice(2));
      if (outcome === "sent")
        ctx.log.info("export.rendered", { slot, sink, format, outcome, sent, refused, unconfirmed, skipped });
      else ctx.log.warn("export.refused", { slot, sink, format, outcome, sent, refused, unconfirmed, skipped, reason });
    }
    a.deliveryRecorded = optionalWrite(
      async () => {
        const at = new Date(ctx.run.clock.now()).toISOString();
        const receipt = RunDeliveryRecord.parse({
          v: 1,
          run_id: ctx.run.run_id,
          instance_id: config.config.instance_id,
          at,
          channels: deliveries.channels(at),
          ...(exports.length && { exports }),
        });
        await store.putRunDelivery(receipt);
        return "saved";
      },
      (outcome) =>
        ctx.log.info("push.delivery.record", {
          status: outcome.state,
          ...(outcome.state === "failed" && { reason: outcome.reason }),
        }),
      performance.now() + DELIVERY_WRITE_MS,
    );

    a.push_status = outcome.post.push_status;
    if (outcome.ledger_record !== null) a.ledger = outcome.ledger_record;
    // A board that did not write is named on the step and degrades nothing (state/persist.ts).
    const note: Token = outcome.codes[0] ?? "posted";
    if (outcome.post_failed) {
      degrade(c, "FAILED_POST", "FAILED_POST");
      return { state: "FAILED_POST", note: "FAILED_POST" };
    }
    if (outcome.degraded) {
      const cause: Token = degradingCodes(outcome.codes)[0] ?? note;
      degrade(c, "DEGRADED", cause);
      return { state: "DEGRADED", note: cause };
    }
    return { note };
  });
}

// the snapshot persist_post writes from code alone, before the agents step (which rewrites it).
async function writeCodeSnapshot(
  ctx: Parameters<Stage>[0],
  c: Composition,
  a: RunArtifacts,
  decided: NonNullable<ReturnType<typeof casesOf>>,
  plans: ReadonlyMap<string, PlanView>,
  risks: ReturnType<typeof recordRiskRanking>,
): Promise<void> {
  const store = c.store;
  const inv = investigationOf(c);
  if (store === null || inv === null) return;
  try {
    const nowMs = ctx.run.clock.now();
    const fold = c.authority?.state ?? null;
    const installed = ctx.run.config.installedScanner;
    const today = installed ? { spent: null } : await agentsToday(c.ledger, a.ledger ?? null, nowMs);
    await writeLiveSnapshot(
      store,
      ctx.log,
      {
        run_id: ctx.run.run_id,
        at: inv.store.aws_now,
        cases: decided,
        risks,
        pqReadiness: recordedPqReadiness(a),
        store: inv.store,
        handles: c.handles,
        fold,
        plans,
        installedScanner: installed,
        agents: agentsSettingOf(
          ctx.run.config,
          ctx.run.home_region,
          today.spent,
          installed ? "unknown" : await agentsLoggingFor(ctx, c, a.hub?.account),
          fold,
        ),
      },
      fullSnapshotStoreOf(store),
      { firstFull: c.fullHeldCasePublication === true },
    );
  } catch (e) {
    ctx.log.error("live.snapshot.failed", { code: "LIVE_SNAPSHOT_WRITE_FAILED", error: errorInfo(e) });
  }
}

// The baked price list, or null: calls then count at stated cost and the failure is logged, never costing the record.
function pricesOrNull(log: ObsLog): ModelPrices | null {
  try {
    return loadModelPrices();
  } catch (e) {
    log.warn("model.prices.unread", { error: errorInfo(e) });
    return null;
  }
}

function boardHeld(held: RunQuietRecord["held"]): { held?: HeldQuiet[] } {
  const listed = heldOnBoard(held).slice(0, BOARD_HELD_MAX);
  return listed.length === 0 ? {} : { held: [...listed] };
}

import type { CloudWatchLogsClient } from "@aws-sdk/client-cloudwatch-logs";
import { z } from "zod";
import { releaseFromEnv } from "../../authority/trust-facts.js";
import { classifyAwsError } from "../../collectors/aws/errors.js";
import { scanLimits } from "../../collectors/budget.js";
import type { PrevRunFootprint } from "../../collectors/controls.js";
import { type K8sTransport, listAll } from "../../collectors/k8s/client.js";
import { imageDigest, SCANNER_CONTAINER } from "../../collectors/k8s/meta.js";
import { withLedgerPolicy } from "../../config/ledger-policy.js";
import { type AlbKeySource, albKeySourceFor } from "../../console/alb.js";
import { REOPEN_WINDOW_DAYS } from "../../diff/lifecycle.js";
import { BehavioralAggregates, ExcludedIndex } from "../../model/aggregates.js";
import {
  type AccountId,
  type EventRecord,
  GENESIS_CHAIN_HASH,
  ImageDigest,
  type IsoDateTime,
  NO_OPERATORS,
  PodName,
  type RunLedgerRecord,
  SET_ASIDE_MAX,
  type SnapshotManifest,
  sha256Hex,
  stateKeys,
} from "../../model/index.js";
import type { TrustedKey, TrustedState } from "../../model/manifest.js";
import type { RunId } from "../../model/primitives.js";
import type { RunProfile } from "../../model/profile.js";
import {
  eventRevocations,
  ResolvedIndex,
  RevocationHistory,
  reactivationKeys,
  resolvedEntries,
  rollRevocations,
} from "../../model/resolved.js";
import { RUN_REQUEST_MAX_TTL_MS, type RunStart, type RunStartTrigger } from "../../model/run-request.js";
import { AssetClassifier, IpClassifier } from "../../normalise/index.js";
import { caseNoticeSignals } from "../../notify/case-notice-signals.js";
import { readCaseNoticeStatus } from "../../notify/case-outbox-status.js";
import { bookVouch, type ChainHead, deliverySignals, headsToWalk, loadBook, withHeads } from "../../notify/delivery.js";
import type { DiedCause } from "../../obs/died.js";
import { errorInfo } from "../../obs/errors.js";
import { logId } from "../../obs/fields.js";
import type { ObsLog } from "../../obs/log.js";
import { type Untrusted, untrusted } from "../../obs/untrusted.js";
import {
  albPinsOf,
  type EnrolmentAnchor,
  type EnrolmentSet,
  latestEnrolmentAnchor,
  newEnrolmentRefusals,
  Resolution,
  readEnrolments,
  resolveOperators,
  spkiFingerprint,
} from "../../policy/enrolments.js";
import { FUTURE_SKEW_MS, REFUSAL_ALERT_THRESHOLD, signatureRefusals } from "../../policy/run-requests.js";
import type { BaselineUnverifiedReason, SelfCode } from "../../rules/selfcodes.js";
import type { SelfSignal } from "../../rules/types.js";
import {
  type Baseline,
  type BaselineSkip,
  bootstrapBaseline,
  chainWalkOutcome,
  checkRunObjects,
  type DigestVerdict,
  isStateError,
  Ledger,
  type LedgerIssue,
  RUN_CHAIN_WINDOW,
  RUN_OBJECT_PROBLEMS,
  type RunListing,
  resolvedWithin,
  type StateStore,
  selectBaseline,
  walkChain,
} from "../../state/index.js";
import { ulidTime } from "../../state/manifest.js";
import { Snapshot } from "../../state/s3.js";
import { readScopedHistory } from "../../state/scoped-history.js";
import { anchorOf, readTrusted, type TrustedAnchor } from "../../state/trusted.js";
import { hubStackOf } from "../agents/ports.js";
import { authorityBucket, authorityPhase, defendOnNow, sdkReleaseObjects, sdkSources, seenFrom } from "../authority.js";
import { readBaselineShown } from "../carried.js";
import { hasHeldCasePublication, publishHeldCases } from "../case-publication.js";
import { transportFor } from "../collect.js";
import { type Composition, degrade } from "../composition.js";
import { fullAnnounced, fullSelfHeld } from "../full-announced.js";
import { MAX_DAY_RECORDS, RUN_ACTIVE_DEADLINE_MS, ulidMs } from "../gate.js";
import type { BaselineStage, StepContext } from "../lifecycle.js";
import { logAnnounced, logBoardSignals, logReadSince } from "../log-announced.js";
import { failedReadReceipt, scanRead, scanReadPass } from "../scan-read.js";
import { installedFlowLogs } from "../scope-flowlogs.js";
import { runStateStore } from "../state-store.js";
import { watchLedger } from "../watch-scope.js";
import { ensureComposition, type StageDeps, ZERO_DIGEST } from "./common.js";

const PodView = z.looseObject({
  metadata: z.looseObject({ name: z.string().optional() }).optional(),
  status: z
    .looseObject({
      containerStatuses: z
        .array(z.looseObject({ name: z.string().optional(), imageID: z.string().optional() }))
        .optional(),
    })
    .optional(),
});

export interface PodDigest {
  name: string;
  // Container statuses the pod reported, digests read or not: a status dropped for want of a digest must not let the
  // one that remains pass for the scanner.
  reported: number;
  containers: { name: string; digest: string }[];
}

// The scanner container of the Job template, by name (collectors/k8s/meta.ts): the cross-check reads that container, so
// an injected sidecar or a re-ordered status list cannot pass for another image.
export { SCANNER_CONTAINER };

// The digest the scanner container ran on a pod: by name, else the digest of a pod that reported a single container.
export function scannerDigest(pod: PodDigest): string | undefined {
  const named = pod.containers.find((c) => c.name === SCANNER_CONTAINER);
  if (named !== undefined) return named.digest;
  return pod.reported === 1 && pod.containers.length === 1 ? pod.containers[0]?.digest : undefined;
}

// The Job pods of the instance namespace: the run's own image digest, and the step-2 digest cross-check.
async function namespacePods(
  ctx: StepContext,
  c: Composition,
  deps: StageDeps,
  ns: string,
): Promise<PodDigest[] | null> {
  let transport: K8sTransport;
  try {
    transport = await transportFor(ctx, c, deps);
  } catch (e) {
    ctx.log.warn("baseline.resident.unavailable", { error: errorInfo(e) });
    return null;
  }
  const items: unknown[] = [];
  const listed = await scanRead("namespace_pods", () =>
    listAll(transport, `/api/v1/namespaces/${ns}/pods`, {
      signal: ctx.signal,
      onPage: (p) => {
        items.push(...p.items);
        return true;
      },
    }),
  );
  if (listed.kind !== "ok" || listed.value.error !== undefined || !listed.value.exhausted) return null;
  return items.flatMap((raw) => {
    const p = PodView.safeParse(raw);
    if (!p.success || p.data.metadata?.name === undefined) return [];
    const statuses = p.data.status?.containerStatuses ?? [];
    const containers = statuses.flatMap((c) => {
      const digest = imageDigest(c.imageID);
      return c.name === undefined || digest === undefined ? [] : [{ name: c.name, digest }];
    });
    return [{ name: p.data.metadata.name, reported: statuses.length, containers }];
  });
}

// What the pod list says about the baseline's image.
export type PodVerdict = "OK" | "SUSPECT" | BaselineUnverifiedReason;

// the baseline's own Job pod (`pod_name`) still present with the baseline's imageID on its scanner container → OK;
// present with another digest → SUSPECT; pod gone → POD_GONE; the namespace unreadable, or the pod carrying no digest →
// UNREADABLE; a baseline that never learned its own digest → UNSTAMPED.
export function verifyDigest(
  manifest: Pick<SnapshotManifest, "image_digest" | "pod_name">,
  pods: PodDigest[] | null,
): PodVerdict {
  if (manifest.image_digest === ZERO_DIGEST) return "UNSTAMPED";
  if (pods === null) return "UNREADABLE";
  if (manifest.pod_name !== undefined) {
    const pod = pods.find((p) => p.name === manifest.pod_name);
    if (pod === undefined) return "POD_GONE";
    const seen = scannerDigest(pod);
    if (seen === undefined) return "UNREADABLE";
    return seen === manifest.image_digest ? "OK" : "SUSPECT";
  }
  return pods.some((p) => scannerDigest(p) === manifest.image_digest) ? "OK" : "POD_GONE";
}

// A finished Job pod outlives its run by the template's ttlSecondsAfterFinished (604800 s in
// charts/wardensec/templates/cronjobs.yaml); past that, its absence is the cluster keeping house.
export const JOB_POD_TTL_MS = 7 * 24 * 3600 * 1000;

export interface BaselineCheckInput {
  manifest: Pick<SnapshotManifest, "run_id" | "image_digest" | "pod_name" | "finished" | "report_hash" | "chain_hash">;
  // The hash-chained ledger record for the same run_id; null when the stream holds none.
  record: RunLedgerRecord | null;
  pods: PodDigest[] | null;
  // This run's own pod, which is never evidence of the baseline.
  ownPod: string | null;
  now: number;
}

export interface BaselineCheck {
  verdict: DigestVerdict;
  // The reason a BASELINE_UNVERIFIED signal carries; null when the channel is owed nothing.
  signal: BaselineUnverifiedReason | null;
}

// The ledger record vouches for the manifest when it is the same run's, carries the same image digest and the same
// report and chain hashes: the record parsed against its own chain, and Warden cannot rewrite it.
function ledgerAttests(manifest: BaselineCheckInput["manifest"], record: RunLedgerRecord | null): boolean {
  return (
    record !== null &&
    record.run_id === manifest.run_id &&
    record.image_digest !== ZERO_DIGEST &&
    record.image_digest === manifest.image_digest &&
    record.report_hash === manifest.report_hash &&
    record.chain_hash === manifest.chain_hash
  );
}

// The record for the same run says the run wrote something else: a manifest rewritten in the bucket after its
// append-only record was chained. A record that never learned its digest contradicts nothing about the image.
function ledgerContradicts(manifest: BaselineCheckInput["manifest"], record: RunLedgerRecord | null): boolean {
  return (
    record !== null &&
    record.run_id === manifest.run_id &&
    (record.report_hash !== manifest.report_hash ||
      record.chain_hash !== manifest.chain_hash ||
      (record.image_digest !== ZERO_DIGEST && record.image_digest !== manifest.image_digest))
  );
}

// In-cluster the namespace listing always holds the pod issuing the request.
function ownPodListed(input: BaselineCheckInput): boolean {
  return input.ownPod === null || input.pods?.some((p) => p.name === input.ownPod) === true;
}

// successfulJobsHistoryLimit on the scan CronJob (charts/wardensec/templates/cronjobs.yaml).
export const SUCCESSFUL_JOBS_HISTORY_LIMIT = 3;

// A pod past its TTL, or a namespace holding no pod but this run's own, is absence with a cause.
function absenceExplained(input: BaselineCheckInput, pods: PodDigest[]): boolean {
  if (Date.parse(input.manifest.finished) + JOB_POD_TTL_MS <= input.now) return true;
  if (input.ownPod === null) return pods.length === 0;
  const others = pods.filter((p) => p.name !== input.ownPod);
  return pods.length > 0 && (others.length === 0 || others.length >= SUCCESSFUL_JOBS_HISTORY_LIMIT);
}

// The baseline verdict in full: a contradiction — the pod running another image, or the run's own chained record
// disagreeing with the manifest — is SUSPECT whatever else says (the pod proves the image, the record proves the
// report; neither clears the other); the pod or the ledger attests the rest; an unattested absence with a cause is
// recorded UNVERIFIED and raises nothing.
export function checkBaseline(input: BaselineCheckInput): BaselineCheck {
  const seen = verifyDigest(input.manifest, input.pods);
  const pod = seen === "POD_GONE" && !ownPodListed(input) ? "UNREADABLE" : seen;
  if (pod === "SUSPECT" || ledgerContradicts(input.manifest, input.record)) return { verdict: "SUSPECT", signal: null };
  if (pod === "OK" || ledgerAttests(input.manifest, input.record)) return { verdict: "OK", signal: null };
  if (pod === "POD_GONE" && input.pods !== null && absenceExplained(input, input.pods))
    return { verdict: "UNVERIFIED", signal: null };
  return { verdict: "UNVERIFIED", signal: pod };
}

function spokesAssumed(manifest: SnapshotManifest, hub: string): string[] {
  return manifest.coverage.accounts.filter((account) => {
    if (account === hub) return false;
    const mine = manifest.coverage.receipts.filter((r) => r.account === account);
    return mine.length > 0 && !mine.every((r) => r.status === "FAILED" && r.reason === "AccessDenied");
  });
}

// The console's credential ledger, read against the newest manifest's anchor and applied before any
// decision.
async function readRunEnrolments(
  ctx: StepContext,
  store: StateStore,
  anchor: EnrolmentAnchor,
  account: string,
  signals: SelfSignal[],
  albKeys?: (ctx: StepContext) => AlbKeySource | null,
): Promise<EnrolmentSet> {
  const loaded = ctx.run.config;
  const file = loaded.operators ?? NO_OPERATORS;
  const edge = albPinsOf(loaded.config.console);
  const edgeKeys = albKeys !== undefined ? albKeys(ctx) : albKeySourceFor(edge);
  const read = await scanRead("enrolments_read", () =>
    readEnrolments(store, {
      instanceId: loaded.config.instance_id,
      anchor,
      operators: file,
      rpId: loaded.config.console.signing_hostname ?? undefined,
      now: new Date(ctx.run.clock.now()),
      edge,
      edgeKeys,
    }),
  );
  let set: EnrolmentSet;
  if (read.kind === "ok") {
    set = read.value;
  } else {
    if (read.kind === "gap") ctx.log.warn("ledger.credentials.unreadable", { error: errorInfo(read.gap.error) });
    set = {
      head: anchor.head,
      count: anchor.count,
      hash: anchor.hash,
      broken: { why: "unreadable", at: null },
      enrolled: [],
      revoked: [],
      refused: [],
      state: new Resolution(file),
    };
  }
  if (set.broken !== null) {
    signals.push({
      code: "ENROLMENTS_CHAIN_BROKEN",
      account,
      subject: set.broken.why,
      facts: { at: set.broken.at ?? "none" },
    });
    ctx.log.warn("ledger.credentials.unverified", { why: set.broken.why, at: idHash(set.broken.at) });
    return set;
  }
  // New since the anchor: the records this run is the first to apply.
  for (const record of set.enrolled.slice(anchor.count).filter((e) => e.first)) {
    signals.push({
      code: "CREDENTIAL_FIRST_ENROLMENT",
      account,
      subject: record.id,
      facts: { fingerprint: spkiFingerprint(record.credential.public_key).slice(0, 16) },
    });
  }
  for (const r of newEnrolmentRefusals(set).slice(0, 20)) {
    signals.push({ code: "ENROLMENT_REFUSED", account, subject: r.id, facts: { why: r.why } });
  }
  ctx.log.info("ledger.credentials.read", {
    head: idHash(set.head),
    count: set.count,
    enrolled: set.enrolled.length,
    revoked: set.revoked.length,
    refused: set.refused.length,
  });
  return set;
}

// The pins a first enrolment's load balancer token is verified against, from config alone: the same three values the
// console's own sign-in is pinned to (src/console/identity.ts).
function idHash(id: string | null): Untrusted | null {
  return id === null ? null : untrusted(id);
}

// Step 2 (inside scope): the state layer's baseline load (4a).
export function baseline(deps: StageDeps): BaselineStage {
  return async (ctx, a) => {
    const c = ensureComposition(ctx, a, deps);
    const hub = a.hub;
    const plan = a.plan;
    if (hub === undefined || plan === undefined) throw new Error("hub session missing before the baseline");
    const config = ctx.run.config.config;
    const clients =
      deps.state?.(ctx, hub) ??
      ({
        s3: ctx.clients.client("s3", { account: hub.account, region: ctx.run.home_region }),
        logs: ctx.clients.client("logs", { account: hub.account, region: ctx.run.home_region }),
      } as const);
    const store = runStateStore(ctx, clients.s3, config.scan.profile);
    await scanRead("state_lock_verify", () => store.verifyLock(config.state.retention_days));
    // A lock that does not hold throws above and the run stops; reaching here is the read that it holds.
    c.stateLocked = true;
    const ledger = new Ledger({
      logs: clients.logs,
      store,
      instance_id: config.instance_id,
      profile: config.scan.profile,
      log_group: config.ledger.log_group,
      log: ctx.log,
      clock: () => new Date(ctx.run.clock.now()),
    });
    // This step's own ledger reads end with the step. `ledger` itself outlives it: persist writes the record with it.
    const logs = endingWith(clients.logs, ctx.signal);
    const scopeLedger = new Ledger({
      logs,
      store,
      instance_id: config.instance_id,
      profile: config.scan.profile,
      log_group: config.ledger.log_group,
      log: ctx.log,
      clock: () => new Date(ctx.run.clock.now()),
    });
    // The console writes decisions, enrolments and run requests under the instance's full prefix; an operator's
    // decision holds for every run of the instance, so a `log` run reads those two ledgers from the full scope while
    // its own anchors, boards and requests stay its own.
    c.consoleStore = config.scan.profile === "full" ? store : store.withProfile("full");
    c.store = store;
    c.ledger = ledger;

    const headsRead = await scanRead("ledger_heads", () => scopeLedger.readHeads());
    if (headsRead.kind !== "ok") throw new Error("ledger heads verification failed");
    const heads = headsRead.value;
    c.heads = heads;
    if (heads.status === "MISMATCH") {
      c.signals.push({ code: "LEDGER_MISMATCH", account: hub.account, subject: heads.reason ?? "heads" });
    }
    if (heads.status === "PARTIAL_WRITE") {
      c.signals.push({
        code: "LEDGER_PARTIAL_WRITE",
        account: hub.account,
        subject: "s3_head",
        facts: { repaired: heads.repaired },
      });
    }

    c.signals.push(...ledgerIssueSignals(heads.issues, hub.account));
    // The case pointer the previous run held when its own record had not read back yet (src/run/case-publication.ts).
    const held = await publishHeldCases(store, heads, ctx.log, ctx);
    if (held.kind === "unpublished") c.unpublishedCases = { run_id: held.run_id, cases: held.cases };
    if (held.kind === "unproved") c.unpublishedCases = { run_id: held.run_id, cases: null };
    c.signals.push(...(await runObjectSignals(ctx.log, store, heads.head ?? null, hub.account)));
    // the push step's delivery book, and what the round that wrote it left to raise: a target silent for 24 hours, a
    // report withheld or given up.
    const sibling = new Ledger({
      logs,
      store,
      instance_id: config.instance_id,
      profile: config.scan.profile === "full" ? "log" : "full",
      log_group: config.ledger.log_group,
      log: ctx.log,
      clock: () => new Date(ctx.run.clock.now()),
    });
    const otherRead = await scanRead("sibling_ledger_read", () => sibling.latestCwlRecord());
    const other = otherRead.kind === "ok" ? otherRead.value.record : null;
    const books = c.consoleStore ?? store;
    const loaded = await loadBook(
      {
        getBytes: (key) => scanReadPass("scope_ancillary_state", () => books.getBytes(key, undefined, ctx.signal)),
      },
      stateKeys.delivery({ instance_id: config.instance_id, profile: config.scan.profile }),
      ctx.run.clock.now(),
      heads.head?.delivery,
      bookVouch([heads.head ?? null, other]),
    );
    if (!loaded.read) ctx.log.info("push.delivery", { book: "seeded" });
    // the letter's chain line: both profiles' newest heads (count and chain_hash), this profile's from its ledger head
    // and the sibling's from its write-once stream, each counted forward from the head the book held.
    const read =
      config.scan.profile === "full"
        ? { full: heads.head ?? null, log: other }
        : config.scan.profile === "log"
          ? { full: other, log: heads.head ?? null }
          : { full: null, log: null };
    const walked: { full?: ChainHead | "failed"; log?: ChainHead | "failed" } = {};
    for (const p of headsToWalk(loaded.book, read)) {
      const from = read[p];
      const chain = p === config.scan.profile ? scopeLedger : sibling;
      const walkRes = await scanRead("sibling_ledger_read", () => chain.chainedSince(from, 0));
      walked[p] =
        walkRes.kind === "ok" && walkRes.value.complete && from !== null
          ? { count: walkRes.value.records.length, chain_hash: from.chain_hash }
          : "failed";
      ctx.log.info("push.delivery", { chain: p, walk: walked[p] === "failed" ? "failed" : "counted" });
    }
    c.delivery = withHeads(loaded.book, read, walked);
    c.chainRecords = [heads.head, other].filter((r) => r != null);
    // A full run carries the watch start the change checks' chain recorded (a log run reads the full chain's below).
    if (config.scan.profile === "full") {
      c.siblingWatching =
        (await manifestAt(store.withProfile("log"), other?.run_id ?? null, ctx.log, ctx.signal))?.watching_since ??
        null;
    }
    c.signals.push(...deliverySignals(loaded.book, ctx.run.clock.now(), hub.account));
    // The case alerts that reached nobody. Every sweep, full or change check, keeps them in the full profile's record.
    const alerts = await readCaseNoticeStatus(
      { instance_id: config.instance_id, profile: "full" },
      (key, max) => scanReadPass("scope_ancillary_state", () => books.getBytesWithEtag(key, max, false, ctx.signal)),
      ctx.run.clock.now(),
    );
    if (alerts === "unread") ctx.log.info("push.delivery", { case_alerts: "unread" });
    c.signals.push(...caseNoticeSignals(alerts, ctx.run.clock.now(), hub.account));

    // The authority fold: before anything is analysed.
    const authoritySources =
      deps.authority !== undefined
        ? deps.authority(ctx, hub)
        : deps.state !== undefined
          ? null
          : (signal: AbortSignal) =>
              sdkSources(
                clients.s3,
                ctx.clients.client("iam", { account: hub.account, region: ctx.run.home_region }),
                authorityBucket(hub.account, config.instance_id, config.authority.generation),
                signal,
                // the run facts for the first-week baseline, from this group's full-run streams.
                { logs: clients.logs, group: config.ledger.log_group },
              );
    if (authoritySources !== null) {
      // the release this scanner runs and the release bucket, from its environment, read with its own session.
      const running = releaseFromEnv(ctx.run.env);
      const releaseBucket = deps.authority === undefined && deps.state === undefined ? running.bucket : null;
      const trust = {
        ...(running.release === undefined ? {} : { release: running.release }),
        ...(deps.releaseObjects !== undefined
          ? { releaseObjects: deps.releaseObjects }
          : releaseBucket === null
            ? {}
            : {
                releaseObjects: (signal: AbortSignal) =>
                  sdkReleaseObjects(clients.s3, releaseBucket, hub.account, signal),
              }),
      };
      const clock = () => (deps.authorityClock === undefined ? {} : { clock: deps.authorityClock(ctx) });
      c.authority = await authorityPhase({
        ctx,
        hub,
        store,
        sources: authoritySources,
        ...trust,
        seen: seenFrom(heads.head),
        ...clock(),
      });
      // Defend's residue check asks the ledger again once the estate is read.
      const ledgerAt = {
        account: hub.account,
        instance_id: config.instance_id,
        generation: config.authority.generation,
      };
      c.defendOnNow = () => defendOnNow({ ...ledgerAt, sources: authoritySources, ...trust, ...clock() });
      c.signals.push(...c.authority.signals);
      // Detection's policy is the ledger's: every key some applied change set, over the defaults in force.
      const ledger = watchLedger(c.authority);
      c.ledgerBase = ctx.run.config;
      ctx.run.config = withLedgerPolicy(ctx.run.config, ledger);
      // the run's rate limits take the signed budgets of this fold before anything is collected.
      ctx.limits.retune(scanLimits(ctx.run.config));
      if (!c.authority.watch && ctx.run.config.installedScanner) {
        let api = "cloudformation:DescribeStacks";
        try {
          ctx.run.config = await installedFlowLogs(
            ctx.run.config,
            c.authority.state,
            plan,
            async () => (await (deps.hubDeploymentStack ?? hubStackOf)(ctx, hub))?.parameters ?? null,
            (command) => {
              api = "s3:GetBucketLocation";
              return ctx.clients
                .client("s3", { account: hub.account, region: plan.home_region })
                .send(command, { abortSignal: ctx.signal });
            },
          );
        } catch (error) {
          a.receipts.push(
            failedReadReceipt("flowlogs", { account: hub.account, region: plan.home_region }, api, error),
          );
          degrade(c, "PARTIAL", "COLLECT_PARTIAL");
        }
      }
      const policy = ctx.run.config.policy;
      c.assets = new AssetClassifier(policy.assets.classes);
      c.ipClass = new IpClassifier(
        policy.network.org_egress_cidrs,
        c.ipRanges.cidrs,
        c.threatFeeds.tor_exits,
        c.threatFeeds.known_bad,
      );
      // One finding per key held at its default; a key is a name from the kernel's table, never record text.
      for (const key of ledger.refused) {
        c.signals.push({ code: "AUTHORITY_POLICY_REFUSED", account: hub.account, subject: key });
      }
    }

    // The chart's namespace (config.namespace), not the install id: a real install's id is never a namespace.
    const pods = await namespacePods(ctx, c, deps, config.namespace);
    const hostname = PodName.safeParse(ctx.run.env.HOSTNAME);
    if (hostname.success) c.podName = hostname.data;
    const ownPod = pods?.find((p) => p.name === c.podName);
    const own = ownPod === undefined ? undefined : scannerDigest(ownPod);
    if (own !== undefined && ImageDigest.safeParse(own).success) c.imageDigest = own;
    if (c.imageDigest === ZERO_DIGEST) ctx.log.warn("baseline.image.unknown", {});

    // The ledger record for a candidate: the CWL head when it is that run's, else its own stream. A stream that cannot
    // be read attests nothing; it is not a reason to fail the walk.
    const recordFor = async (runId: string): Promise<RunLedgerRecord | null> => {
      if (heads.cwl?.run_id === runId) return heads.cwl;
      const recRead = await scanRead("sibling_ledger_read", () => ledger.recordFor(runId));
      if (recRead.kind === "ok") return recRead.value;
      if (recRead.kind === "gap") {
        ctx.log.warn("baseline.ledger.unreadable", {
          run_id: logId("run_id", runId),
          error: errorInfo(recRead.gap.error),
        });
      }
      return null;
    };
    const checks = new Map<string, BaselineCheck>();
    // The newest run the ledger records. Every manifest newer than it was written by a run that stopped before its
    // ledger record: it is set aside here, never a baseline, and this run chains from the head past it.
    const newestRecorded = heads.head?.run_id ?? null;
    const listingRead = await scanRead("baseline_listing", () => store.listRuns(ctx.signal), {
      retry: { clock: ctx.run.clock, signal: ctx.signal, remaining: () => ctx.deadline.remaining() },
    });
    if (listingRead.kind !== "ok") {
      const error = listingRead.kind === "gap" ? listingRead.gap.error : new Error("baseline listing absent");
      const unread = bootstrapBaseline([], ["STATE_UNREADABLE"]);
      c.baseline = unread;
      c.setAside = [];
      a.baseline = { run_id: unread.run_id, status: unread.status, repost_next: unread.repost };
      c.chainReceipt = {
        code: "RUN_CHAIN_BROKEN",
        status: "unobserved",
        sentence: "Run history was unread. The baseline was not compared in this run.",
      };
      a.receipts.push(
        failedReadReceipt(
          "selfcheck",
          { account: hub.account, region: ctx.run.home_region },
          "s3:ListObjectsV2",
          error,
          { subject: "baseline_history", role: hub.role_arn, permission: "s3:ListBucket" },
        ),
      );
      degrade(c, "PARTIAL", "BASELINE_UNREAD");
      return { state: "PARTIAL", note: "STATE_UNREADABLE" };
    }
    const listing: RunListing[] = listingRead.value;
    const baseline = await selectBaseline(store, {
      listing,
      newest_recorded: newestRecorded,
      recordFor,
      verifyDigest: async (m) => {
        const check = checkBaseline({
          manifest: m,
          record: await recordFor(m.run_id),
          pods,
          ownPod: c.podName,
          now: ctx.run.clock.now(),
        });
        checks.set(m.run_id, check);
        return check.verdict;
      },
    });
    c.baseline = baseline;
    a.baseline = { run_id: baseline.run_id, status: baseline.status, repost_next: baseline.repost };
    c.setAside = baseline.skipped
      .filter((s) => s.reason === "unrecorded")
      .map((s) => s.run_id)
      .slice(0, SET_ASIDE_MAX);
    if (c.setAside.length > 0) {
      ctx.log.warn("died.unledgered", {
        set_aside: c.setAside.map((id) => logId("run_id", id)),
        newest_recorded: newestRecorded === null ? null : logId("run_id", newestRecorded),
      });
    }
    c.signals.push(...signalsFromBaselineSkips(baseline.skipped, hub.account));
    const reason = baseline.run_id === null ? null : (checks.get(baseline.run_id)?.signal ?? null);
    if (baseline.mode === "BASELINE" && baseline.run_id !== null && reason !== null) {
      c.signals.push({
        code: "BASELINE_UNVERIFIED",
        account: hub.account,
        subject: baseline.run_id,
        facts: { reason },
      });
    }
    if (baseline.issues.includes("STATE_UNREADABLE")) {
      c.signals.push({ code: "COVERAGE_GAP", account: hub.account, subject: "state_bucket" });
    }

    // Trusted state: the behaviour baseline and the REOPENED history are read at the versions the newest chained run
    // recorded, never at whatever the keys hold now.
    const fullStore = c.consoleStore ?? store;
    const ownAnchor = await trustedAnchorAt(store, heads.head?.run_id ?? null, ctx.log, ctx.signal);
    const fullAnchor =
      config.scan.profile === "full"
        ? ownAnchor
        : await fullAnchorOf(
            c,
            fullStore,
            new Ledger({
              logs,
              store: fullStore,
              instance_id: config.instance_id,
              profile: "full",
              log_group: config.ledger.log_group,
              log: ctx.log,
              clock: () => new Date(ctx.run.clock.now()),
            }),
            ctx,
          );
    // A log run reads the burst rows the full scan's newest board told, so neither chain tells a repeat twice.
    if (config.scan.profile !== "full") {
      c.fullAnnounced = await fullAnnounced(fullStore, c.fullHead?.run_id ?? null, config.instance_id);
      c.fullSelfHeld = await fullSelfHeld(fullStore, c.fullHead?.run_id ?? null, config.instance_id);
      ctx.log.info("baseline.log_boards.read", {
        profile: "full",
        boards: c.fullAnnounced === null ? 0 : 1,
        unread: c.fullAnnounced === null ? 1 : 0,
        announced: c.fullAnnounced?.size ?? 0,
      });
    }
    const aggregatesRead = await readTrusted(
      fullStore,
      fullAnchor,
      "aggregates",
      fullStore.aggregatesKey(),
      BehavioralAggregates,
    );
    const resolvedRead = await readTrusted(store, ownAnchor, "resolved_index", store.resolvedIndexKey(), ResolvedIndex);
    // the day's exclusion union, read only by the profile that writes it. A bound index that cannot be read leaves the
    // day's earlier exclusions unknown, and the learn step then teaches nothing.
    const excludedRead =
      config.scan.profile === "full"
        ? await readTrusted(store, ownAnchor, "excluded_index", store.excludedIndexKey(), ExcludedIndex)
        : null;
    c.excludedPrior = excludedRead?.value ?? null;
    c.excludedUnread = excludedRead !== null && (excludedRead.status === "unreadable" || excludedRead.rewrite !== null);
    if (aggregatesRead.status === "bound") {
      try {
        const history = await readScopedHistory(
          fullStore,
          (config.scan.profile === "full" ? heads.head : c.fullHead) ?? null,
        );
        if (history) c.previousHistory = history;
      } catch (e) {
        ctx.log.warn("state.trusted.read", { scoped_history: "unreadable", error: errorInfo(e) });
      }
    }
    c.previousAggregates = aggregatesRead.value;
    c.syncAggregatesBound = aggregatesRead.status === "bound";
    c.trustedPrior = priorBindings(ownAnchor, config.scan.profile);
    // the vulns step reads vulns/knowledge.json under the same anchor.
    c.trustedAnchor = ownAnchor;
    // A run set aside (it wrote its manifest, then stopped before its ledger record) may have written the current
    // version itself. It is still raised, never explained away: a manifest is a bucket write too.
    const rewrites = [aggregatesRead.rewrite, resolvedRead.rewrite, excludedRead?.rewrite ?? null].filter(
      (r) => r !== null,
    );
    const stoppedVersions =
      rewrites.length === 0 ? new Set<string>() : await setAsideVersions(store, c.setAside, ctx.signal);
    for (const rewrite of rewrites) {
      c.signals.push({
        code: "STATE_OBJECT_REWRITTEN",
        account: hub.account,
        subject: rewrite.name,
        facts: {
          current: rewrite.current,
          recorded: rewrite.recorded,
          writer: stoppedVersions.has(`${rewrite.name}:${rewrite.current}`) ? "stopped_run" : "unknown",
        },
      });
    }
    ctx.log.info("state.trusted.read", {
      anchor: ownAnchor.kind,
      full_anchor: fullAnchor.kind,
      aggregates: aggregatesRead.status,
      resolved_index: resolvedRead.status,
      excluded_index: excludedRead?.status ?? "none",
      rewritten: rewrites.length,
    });
    const now = new Date(ctx.run.clock.now());
    // Runs that started after the newest ledger record and stopped before writing a manifest: a start marker and
    // nothing else.
    for (const stopped of await stoppedRuns(store, listing, {
      own: ctx.run.run_id,
      ownTrigger: ctx.run.trigger,
      newestRecorded,
      now: now.getTime(),
      log: ctx.log,
    })) {
      const cause = await stoppedCause(store, c, stopped.run_id, ctx.log);
      c.signals.push({
        code: "RUN_STOPPED",
        account: hub.account,
        subject: stopped.run_id,
        facts: {
          stopped_before: "manifest",
          ...(stopped.trigger === undefined ? {} : { trigger: stopped.trigger }),
          ...(cause === null ? {} : { cause }),
        },
      });
    }
    // / SECURITY.md property 11: recompute the run chain over a bounded window of the newest manifests. A rewritten
    // history reaches the channel the day it is rewritten, at the shape DECISIONS_CHAIN_BROKEN already has; the whole
    // walk to genesis is `warden verify`, which an auditor runs offline. The facts say how far this one reached, so
    // a CRITICAL that verified 30 links never reads as a proof about run 400. The ledger head anchors the newest end: a
    // run whose every `runs/` object carries a delete marker is not in the listing at all, so nothing derived from the
    // listing can report it. `heads.head` is the CWL record wherever there is one (state/ledger.ts classifyHeads),
    // which is the authority and is not an S3 object to hide.
    const { walk, unread } = await readScanChain(ctx, store, listing, heads.head?.run_id ?? null);
    c.chainWalk = walk;
    for (const { run_id, error, observations } of unread) {
      a.receipts.push(
        failedReadReceipt("selfcheck", { account: hub.account, region: ctx.run.home_region }, "s3:GetObject", error, {
          subject: observations === true ? `receipt_observations/${run_id}` : `manifest/${run_id}`,
          role: hub.role_arn,
          permission: "s3:GetObject",
        }),
      );
    }
    if (unread.length > 0) degrade(c, "PARTIAL");
    // A walk that verified nothing is not a walk that verified everything. `walkChain` stops at the first manifest it
    // cannot read, so a throttled GetObject, a partial write or a manifest a newer build wrote can leave the run zero
    // links — and `verifyChain([])` is `ok`.
    const outcome = chainWalkOutcome(walk);
    const stoppedAt = walk.verdict.ok ? (walk.unreadable[0] ?? walk.missing[0]) : walk.verdict.run_id;
    if (outcome === "break" || outcome === "hole") {
      c.signals.push({
        code: "RUN_CHAIN_BROKEN",
        account: hub.account,
        // A run the ledger names and the listing does not is its own subject: `unreadable_manifest` sends the reader to
        // one run's key, and this one is a run with no key left to look at.
        subject: walk.verdict.ok
          ? walk.unreadable.length > 0
            ? "unreadable_manifest"
            : "run_not_listed"
          : walk.verdict.reason,
        facts: {
          links: walk.links.length,
          listed: walk.listed,
          unreadable: walk.unreadable.length,
          missing: walk.missing.length,
          from_genesis: walk.from_genesis,
          ...(stoppedAt === undefined ? {} : { at: stoppedAt }),
        },
      });
      ctx.log.error("chain.unverified", {
        at: stoppedAt === undefined ? null : logId("run_id", stoppedAt),
        outcome,
        links: walk.links.length,
        listed: walk.listed,
      });
    }
    // The receipt the lifecycle reads (analyse.ts).
    const unlooked =
      outcome === "empty"
        ? "Warden found no run manifest in the state bucket, so nothing here says whether the run history still links."
        : walk.unreadable.length === 0 && walk.missing[0] !== undefined
          ? `The ledger records run ${walk.missing[0]} and the state bucket lists none of its objects, so the newest end of the run history was not re-linked this run.`
          : `Warden could not read ${stoppedAt ?? "a listed manifest"} and stopped there, so the ${walk.listed} listed runs were not re-linked this run.`;
    c.chainReceipt =
      outcome === "verified" || outcome === "break"
        ? { code: "RUN_CHAIN_BROKEN", status: "complete", sentence: null }
        : { code: "RUN_CHAIN_BROKEN", status: "unobserved", sentence: unlooked };
    // Keeper keys were checked in the authority fold. Only a legacy roster or a pinned history needs the
    // frozen console ledger. The scanner cannot list console/operators to prove that an unused head is absent.
    c.enrolmentsAnchor = await latestEnrolmentAnchor(store, listing);
    const roster = ctx.run.config.operators ?? NO_OPERATORS;
    const { head, count, hash, refused } = c.enrolmentsAnchor;
    const legacy = roster.operators.length > 0 || head !== null || count !== 0 || hash !== null || refused.length > 0;
    if (c.authority === null || legacy) {
      c.enrolments = await readRunEnrolments(
        ctx,
        c.consoleStore ?? store,
        c.enrolmentsAnchor,
        hub.account,
        c.signals,
        deps.albKeys,
      );
    }
    c.operators = resolveOperators(roster, c.enrolments);
    // Signed run requests the tick gate refused today (policy/run-requests.ts). Only where a console exists to write
    // one: with no console there is no prefix to read and no request to refuse.
    if (ctx.run.config.config.console.enabled) {
      const observation = await refusedRunRequests(store, now, ctx.signal);
      if (!observation.complete) {
        a.receipts.push(
          failedReadReceipt(
            "selfcheck",
            { account: hub.account, region: ctx.run.home_region },
            observation.api,
            observation.error,
            {
              subject: "run_request_records",
              role: hub.role_arn,
            },
          ),
        );
        degrade(c, "PARTIAL");
      }
      if (observation.count > REFUSAL_ALERT_THRESHOLD) {
        c.signals.push({
          code: "RUN_REQUEST_REFUSED",
          account: hub.account,
          subject: "signature",
          facts: {
            refused_today: observation.count,
            threshold: REFUSAL_ALERT_THRESHOLD,
            lower_bound: !observation.complete,
          },
        });
        ctx.log.error("gate.requests.unverified", {
          refused_today: observation.count,
          lower_bound: !observation.complete,
        });
      }
    }
    // The REOPENED history: resolved/index.json, rolled every run (model/resolved.ts).
    const index = resolvedRead.value;
    const writerStopped = index !== null && !completedRun(baseline, index.run_id);
    if (index !== null && baseline.run_id !== null && index.run_id >= baseline.run_id && !writerStopped) {
      c.resolved = resolvedEntries(index, now.toISOString(), REOPEN_WINDOW_DAYS);
    } else {
      const resolved = await resolvedWithin(store, listing, REOPEN_WINDOW_DAYS, now);
      c.resolved = [...resolved].map(([fingerprint, resolved_at]) => ({ fingerprint, resolved_at }));
      ctx.log.info("baseline.history.read", {
        entries: c.resolved.length,
        index_run: index === null ? null : logId("run_id", index.run_id),
        baseline_run: baseline.run_id === null ? null : logId("run_id", baseline.run_id),
        index_writer_stopped: writerStopped,
      });
    }

    const history = await loadRevocations(
      store,
      ledger,
      heads.head,
      listing.filter(
        (r) =>
          r.manifest && (newestRecorded === null || (r.run_id <= newestRecorded && completedRun(baseline, r.run_id))),
      ),
      now,
      ctx.signal,
    );
    c.revocations = history.points;
    c.revocationGap = !history.complete;
    if (history.bounded) {
      ctx.log.info("baseline.history.read", { revocation_window_bounded: true, revocations: history.points.length });
    }
    if (!history.complete || history.damaged) {
      a.receipts.push(
        failedReadReceipt(
          "selfcheck",
          { account: hub.account, region: ctx.run.home_region },
          "s3:GetObject",
          new Error("RevocationHistoryUnread"),
          { subject: "revocation_history", role: hub.role_arn, permission: "s3:GetObject" },
        ),
      );
      c.signals.push({ code: "COVERAGE_GAP", account: hub.account, subject: "revocation_history" });
      degrade(c, "PARTIAL", "SCOPE_STATE_UNREAD");
    }

    // What the change and hourly checks already announced inside this scan's event window: those findings are open on
    // this board, never NEW again. A board it cannot read announces nothing, and the run says so.
    if (config.scan.profile === "full" && baseline.mode === "BASELINE") {
      const since = logReadSince(
        now.toISOString() as IsoDateTime,
        baseline.manifest?.event_window.reached_from_by_scope,
      );
      const read = await logAnnounced(store.withProfile("log"), config.instance_id, since);
      c.logAnnounced = read;
      ctx.log.info("baseline.log_boards.read", {
        boards: read.boards,
        unread: read.unread,
        undelivered: read.undelivered,
        truncated: read.truncated,
        announced: read.byFingerprint.size,
      });
      c.signals.push(...logBoardSignals(read, hub.account));
    }

    const manifest = baseline.manifest;
    if (baseline.mode === "BASELINE" && manifest !== null && baseline.run_id !== null) {
      let subject = "baseline_snapshot";
      const retry = { clock: ctx.run.clock, signal: ctx.signal, remaining: () => ctx.deadline.remaining() };
      try {
        const snapRead = await scanRead(
          "baseline_snapshot",
          async () => {
            const value = await store.getBaselineSnapshot(manifest.run_id, undefined, ctx.signal);
            ctx.signal.throwIfAborted();
            c.baselineSnapshot = value;
          },
          { retry },
        );
        if (snapRead.kind === "gap") throw snapRead.gap.error;
        if (c.baselineSnapshot === null)
          throw Object.assign(new Error("missing baseline snapshot"), { name: "NotFound" });
        subject = "baseline_board";
        const boardRead = await scanRead(
          "baseline_board",
          async () => {
            const value = await store.getFindings(manifest.run_id, ctx.signal);
            ctx.signal.throwIfAborted();
            c.baselineBoard = value;
          },
          { retry },
        );
        if (boardRead.kind === "gap") throw boardRead.gap.error;
        if (c.baselineBoard === null) throw Object.assign(new Error("missing baseline board"), { name: "NotFound" });
        subject = "baseline_shown";
        const shownRead = await scanRead(
          "baseline_shown",
          async () => {
            const value = await readBaselineShown(store, manifest.run_id, c.baselineBoard?.findings ?? [], ctx.signal);
            ctx.signal.throwIfAborted();
            c.baselineShown = value;
          },
          { retry },
        );
        if (shownRead.kind === "gap") throw shownRead.gap.error;
        if (c.baselineShown?.contain_unread === true)
          ctx.log.warn("state.objects.unreadable", { run_id: logId("run_id", manifest.run_id), part: "contain" });
      } catch (error) {
        c.baselineSnapshot = null;
        c.baselineBoard = null;
        c.baselineShown = null;
        const skipped = [...baseline.skipped, { run_id: manifest.run_id, reason: "invalid" as const }];
        const degraded = bootstrapBaseline(skipped, [...baseline.issues, "STATE_UNREADABLE"]);
        c.baseline = degraded;
        a.baseline = { run_id: degraded.run_id, status: degraded.status, repost_next: degraded.repost };
        if (isStateError(error, "STATE_OBJECT_INVALID")) {
          c.signals.push({ code: "COVERAGE_GAP", account: hub.account, subject: "state_bucket" });
          ctx.log.warn("baseline.unparsed", {
            baseline_run_id: logId("run_id", manifest.run_id),
            error: errorInfo(error),
          });
          return { note: "BOOTSTRAP" };
        }
        a.receipts.push(
          failedReadReceipt("selfcheck", { account: hub.account, region: ctx.run.home_region }, "s3:GetObject", error, {
            subject,
            role: hub.role_arn,
            permission: "s3:GetObject",
          }),
        );
        degrade(c, "PARTIAL", "BASELINE_UNREAD");
        return { state: "PARTIAL", note: "STATE_UNREADABLE" };
      }
      const footprint: PrevRunFootprint = {
        run_id: manifest.run_id,
        started: manifest.started,
        finished: manifest.finished,
        hub_account: hub.account,
        hub_role_arn: hub.role_arn ?? hub.arn,
        hub_session_name: manifest.hub_session_name,
        sts_region: manifest.sts_region,
        home_region: plan.home_region,
        spokes_assumed: spokesAssumed(manifest, hub.account),
        iam_read: manifest.coverage.receipts.some((r) => r.collector === "iam" && r.status !== "SKIPPED"),
      };
      c.footprint = footprint;
    }
    ctx.log.info("baseline.selected", {
      mode: baseline.mode,
      baseline_run_id: baseline.run_id === null ? null : logId("run_id", baseline.run_id),
      baseline_status: baseline.status,
      repost: baseline.repost,
      skipped: baseline.skipped.length,
      ledger: heads.status,
    });
    return {
      note: baseline.mode,
      ...(unread.length === 0 && history.complete && !history.damaged ? {} : { state: "PARTIAL" as const }),
    };
  };
}

/** Read the scan's history window without extending the contiguous chain across an unread link. */
export async function readScanChain(
  ctx: Pick<StepContext, "run" | "signal" | "deadline">,
  store: Pick<StateStore, "getManifest">,
  listing: readonly RunListing[],
  newestRecorded: RunId | null,
): Promise<{
  walk: Awaited<ReturnType<typeof walkChain>>;
  unread: { run_id: RunId; error: unknown; observations?: true }[];
}> {
  const failures = new Map<RunId, unknown>();
  const observations = new Map<RunId, string>();
  const getManifest = async (id: RunId): Promise<SnapshotManifest | null> => {
    const res = await scanRead("manifest_chain_get", () => store.getManifest(id, ctx.signal), {
      retry: {
        clock: ctx.run.clock,
        signal: ctx.signal,
        remaining: () => ctx.deadline.remaining(),
        canRetry: (error) => {
          const { cls, status } = classifyAwsError(error);
          return cls === "Throttled" || cls === "Timeout" || (status !== undefined && status >= 500 && status < 600);
        },
      },
    });
    if (res.kind === "gap") {
      failures.set(id, res.gap.error);
      throw res.gap.error;
    }
    const manifest = res.kind === "ok" ? res.value : null;
    if (manifest?.observations_unread !== undefined) {
      const sidecar = await scanRead("manifest_observations_sidecar", () => {
        throw { name: manifest.observations_unread };
      });
      if (sidecar.kind === "gap") observations.set(id, manifest.observations_unread);
    }
    return manifest;
  };
  const walk = await walkChain({ getManifest }, listing, { max: RUN_CHAIN_WINDOW, newest_recorded: newestRecorded });
  const unread: { run_id: RunId; error: unknown; observations?: true }[] = [];
  const first = walk.unreadable[0];
  if (first !== undefined) {
    unread.push({ run_id: first, error: failures.get(first) ?? { name: "ManifestMissing" } });
    // Earlier manifests can still be inspected independently. Their results never advance this walk's checkpoint.
    const window = listing.filter((run) => run.manifest || run.post).slice(0, RUN_CHAIN_WINDOW);
    const start = window.findIndex((run) => run.run_id === first);
    for (const run of window.slice(start + 1)) {
      if (ctx.signal.aborted) break;
      const manifest = run.manifest ? await getManifest(run.run_id).catch(() => null) : null;
      if (manifest?.run_id === run.run_id) continue;
      const error = failures.get(run.run_id) ?? { name: manifest === null ? "ManifestMissing" : "ManifestWrongRun" };
      unread.push({ run_id: run.run_id, error });
    }
  }
  for (const [run_id, cause] of observations) {
    unread.push({ run_id, error: { name: cause }, observations: true });
  }
  return { walk, unread };
}

// The log client with every request bound to `signal`, for a Ledger that lives no longer than the step.
function endingWith(logs: CloudWatchLogsClient, signal: AbortSignal): CloudWatchLogsClient {
  const send = (command: Parameters<CloudWatchLogsClient["send"]>[0]) => logs.send(command, { abortSignal: signal });
  return { send } as unknown as CloudWatchLogsClient;
}

// Set-aside manifests read at once.
const SET_ASIDE_READS = 8;

// The manifest of the newest chained run; null when there is none or it does not parse.
async function manifestAt(
  store: StateStore,
  runId: RunId | null,
  log: ObsLog,
  signal: AbortSignal,
): Promise<SnapshotManifest | null> {
  if (runId === null) return null;
  const res = await scanRead("scope_ancillary_state", () => store.getManifest(runId, signal));
  if (res.kind === "ok") return res.value;
  if (res.kind === "gap") {
    if (!isStateError(res.gap.error, "STATE_OBJECT_INVALID")) throw res.gap.error;
    log.warn("baseline.unparsed", { baseline_run_id: logId("run_id", runId), error: errorInfo(res.gap.error) });
  }
  return null;
}

// The manifest of the newest chained run as a trusted-state anchor.
async function trustedAnchorAt(
  store: StateStore,
  runId: RunId | null,
  log: ObsLog,
  signal: AbortSignal,
): Promise<TrustedAnchor> {
  return anchorOf(await manifestAt(store, runId, log, signal));
}

// A log run's anchor on the full profile's ledger head (newestChainedRun's answer), keeping the head record itself for
// the held state its checks that need state read (state/held.ts), and what that run remembers of the rules.
async function fullAnchorOf(
  c: Composition,
  store: StateStore,
  ledger: Ledger,
  ctx: StepContext,
): Promise<TrustedAnchor> {
  const heads = await scanReadPass("sibling_ledger_read", () => ledger.readHeads({ repair: false }));
  const head = heads.cwl;
  c.fullHead = head;
  c.fullHeldCasePublication = await hasHeldCasePublication(store, heads, ctx.log, ctx);
  const manifest = await manifestAt(store, head?.run_id ?? null, ctx.log, ctx.signal);
  c.siblingWatching = manifest?.watching_since ?? null;
  c.fullRules =
    manifest === null
      ? null
      : {
          rulepack_version: manifest.rulepack_version,
          ...(manifest.rules_seen === undefined ? {} : { rules_seen: manifest.rules_seen }),
          ...(manifest.rules_status === undefined ? {} : { rules_status: manifest.rules_status }),
        };
  return anchorOf(manifest);
}

// The trusted versions the set-aside runs' manifests name, as `<name>:<version id>`. An unreadable one names nothing.
async function setAsideVersions(
  store: StateStore,
  runIds: readonly RunId[],
  signal: AbortSignal,
): Promise<Set<string>> {
  const out = new Set<string>();
  const ids = runIds.slice(0, SET_ASIDE_MAX);
  for (let i = 0; i < ids.length; i += SET_ASIDE_READS) {
    const reads = await Promise.all(
      ids
        .slice(i, i + SET_ASIDE_READS)
        .map((runId) => scanRead("scope_ancillary_state", () => store.getManifest(runId, signal))),
    );
    for (const res of reads) {
      if (res.kind === "gap" && !isStateError(res.gap.error, "STATE_OBJECT_INVALID")) throw res.gap.error;
      const manifest = res.kind === "ok" ? res.value : null;
      for (const [name, binding] of Object.entries(manifest?.trusted_state ?? {})) {
        if (binding !== undefined) out.add(`${name}:${binding.version_id}`);
      }
    }
  }
  return out;
}

// The bindings this run carries into its own manifest for an object whose write does not land: the anchor's, for the
// objects this profile writes. A log run never writes the behaviour baseline, so never carries its binding.
function priorBindings(anchor: TrustedAnchor, profile: RunProfile): TrustedState {
  if (anchor.kind !== "bound") return {};
  const own: readonly TrustedKey[] =
    profile === "full" ? ["aggregates", "excluded_index", "resolved_index", "vuln_knowledge"] : ["resolved_index"];
  const out: TrustedState = {};
  for (const name of own) {
    const binding = anchor.state[name];
    if (binding !== undefined) out[name] = binding;
  }
  return out;
}

// What the run ledger's read refused or found rewritten, as self findings (to).
export function ledgerIssueSignals(issues: readonly LedgerIssue[], account: AccountId): SelfSignal[] {
  return issues.map(
    (i) => ({ code: i.code, account, subject: i.run_id, facts: { reason: i.reason } }) satisfies SelfSignal,
  );
}

// Which runs the baseline walk stepped over, as self findings. Two of the five reasons are facts about this
// install rather than about the estate:
//   - `digest_suspect`: the run's own ledger record disagrees with its manifest.
//   - `invalid`: a manifest this install wrote that this image cannot parse. `selectBaseline` walks past it to an
//     older run, so the whole NEW/RESOLVED arithmetic is measured from further back while every other line of the
//     digest reads normal. The usual cause is an image rollback across a schema addition (`rules_seen`), where
//     every manifest the newer image wrote is refused by the older one — up to `max_candidates` of them, which is
//     why this is one finding per run rather than one for the walk: the count is how many generations were lost.
// The other three are ordinary: a run with no manifest, another install's, or a state that is not a baseline.
export function signalsFromBaselineSkips(skipped: readonly BaselineSkip[], account: AccountId): SelfSignal[] {
  const of: Partial<Record<BaselineSkip["reason"], SelfCode>> = {
    digest_suspect: "BASELINE_SUSPECT",
    invalid: "BASELINE_UNREADABLE",
    // Newer than the ledger head: a run that wrote its manifest and stopped before the ledger recorded it.
    unrecorded: "RUN_STOPPED",
  };
  return skipped.flatMap((s) => {
    const code = of[s.reason];
    if (code === undefined) return [];
    return [
      {
        code,
        account,
        subject: s.run_id,
        ...(code === "RUN_STOPPED" ? { facts: { stopped_before: "ledger" } } : {}),
      } satisfies SelfSignal,
    ];
  });
}

async function sealedList(store: StateStore, record: RunLedgerRecord) {
  const sealed = await scanReadPass("scope_ancillary_state", () => store.getObjectsList(record.run_id));
  if (!sealed || sha256Hex(sealed.bytes) !== record.rc?.objects_sha256) throw new Error("Unverified run objects");
  return sealed.list;
}

async function pinnedRevocations(
  store: StateStore,
  runId: RunId,
  list: Awaited<ReturnType<typeof sealedList>>,
  signal?: AbortSignal,
) {
  const key = stateKeys.revocations(store.scope, runId);
  const pin = list.find((o) => o.bucket === "state" && o.key === key);
  if (!pin) return null;
  const value = await scanReadPass("scope_ancillary_state", () => store.getGzJson(RevocationHistory, key, signal, pin));
  if (!value) throw new Error("Missing sealed revocation history");
  return value;
}

export async function readRevocations(store: StateStore, record: RunLedgerRecord | null, signal?: AbortSignal) {
  if (!record?.rc || record.instance_id !== store.instance_id) return null;
  return pinnedRevocations(store, record.run_id, await sealedList(store, record), signal);
}

interface HistoryRead {
  points: RevocationHistory;
  complete: boolean;
  damaged: boolean;
  bounded?: true;
}

export async function loadRevocations(
  store: StateStore,
  ledger: Pick<Ledger, "recordFor">,
  head: RunLedgerRecord | null,
  listing: readonly RunListing[],
  now: Date,
  signal?: AbortSignal,
): Promise<HistoryRead> {
  if (!head) return { points: [], complete: listing.length === 0, damaged: false };
  const read = await scanRead("scope_ancillary_state", () => readRevocations(store, head, signal));
  if (read.kind === "ok" && read.value) return { points: read.value, complete: true, damaged: false };
  const restored = await reconstructRevocations(store, ledger, listing, now, signal, head);
  return { ...restored, damaged: restored.damaged || read.kind === "gap" };
}

const REVOCATION_RUN_LIMIT = 60;

// Replay sealed snapshots back to a verified history or the beginning of the window. A break
// preserves known positives but prevents a partial reconstruction becoming the next trusted history.
export async function reconstructRevocations(
  store: StateStore,
  ledger: Pick<Ledger, "recordFor">,
  listing: readonly RunListing[],
  now: Date,
  signal?: AbortSignal,
  head?: RunLedgerRecord,
): Promise<HistoryRead> {
  const since = now.getTime() - REOPEN_WINDOW_DAYS * 86_400_000;
  const changes: EventRecord[] = [];
  let damaged = false;
  let complete = !head || listing[0]?.run_id === head.run_id;
  let expected = head?.chain_hash;
  const result = (prior: RevocationHistory = []): HistoryRead => ({
    points: rollRevocations(prior, now.toISOString(), REOPEN_WINDOW_DAYS, changes),
    complete,
    damaged,
  });
  // A manifest without a ledger record may be a stopped run. Only the next matching
  // chain link proves it was never committed. Do not skip an unresolved break at the edge.
  let pending = false;
  for (const { run_id } of listing.slice(0, REVOCATION_RUN_LIMIT)) {
    if (ulidTime(run_id).getTime() < since) {
      if (pending) complete = false;
      return result();
    }
    if (signal?.aborted) {
      complete = false;
      break;
    }
    const read = await scanRead("sibling_ledger_read", () => ledger.recordFor(run_id));
    if (read.kind === "ok" && read.value === null && expected !== undefined) {
      pending = true;
      continue;
    }
    const record = read.kind === "ok" ? read.value : null;
    if (!record || record.run_id !== run_id || record.instance_id !== store.instance_id) {
      complete = false;
      continue;
    }
    if (expected && expected !== record.chain_hash) complete = false;
    pending = false;
    if (!record.rc) return { ...result(), bounded: true };
    expected = record.prev_chain_hash;
    const sealed = await scanRead("scope_ancillary_state", () => sealedList(store, record));
    if (sealed.kind !== "ok") {
      complete = false;
      continue;
    }
    const history = await scanRead("scope_ancillary_state", () =>
      pinnedRevocations(store, run_id, sealed.value, signal),
    );
    if (history.kind === "ok" && history.value) return result(history.value);
    if (history.kind === "gap") damaged = true;
    const key = stateKeys.snapshot(store.scope, run_id);
    const pin = sealed.value.find((o) => o.bucket === "state" && o.key === key);
    const snapshot = pin
      ? await scanRead("baseline_snapshot", () => store.getGzJson(Snapshot, key, signal, pin))
      : null;
    const value = snapshot?.kind === "ok" ? snapshot.value : null;
    if (value?.run_id !== run_id || value.instance_id !== store.instance_id) complete = false;
    else
      for (const e of value.events) {
        if (eventRevocations(e).length || reactivationKeys(e).length) changes.push(e);
      }
    if (expected === GENESIS_CHAIN_HASH) return result();
  }
  // At upgrade the old profile may contain hundreds of snapshots but no history object.
  // Seed the next run from the verified window. Actual read and chain gaps still prevent sealing.
  if (!pending && complete && listing.length >= REVOCATION_RUN_LIMIT) return { ...result(), bounded: true };
  complete = false;
  return result();
}

// Whether the run that wrote an object counts as completed for a reader that trusts its writes: the baseline walk
// visits every run newer than the baseline, and names each that left no manifest or one the ledger does not record.
export function completedRun(baseline: Pick<Baseline, "skipped">, runId: RunId): boolean {
  return !baseline.skipped.some(
    (s) => s.run_id === runId && (s.reason === "no_manifest" || s.reason === "unrecorded" || s.reason === "set_aside"),
  );
}

// How many start markers one run reads to tell a stopped run from one in flight.
export const STOPPED_MARKER_READS = 16;

// The cause of a stopped run: the one this run's sweep found, else the died record a run of any profile wrote. Null
// when no sweep has reached it yet (it is still inside the active deadline) or the record cannot be read.
async function stoppedCause(
  store: Pick<StateStore, "getDied">,
  c: Pick<Composition, "died">,
  runId: RunId,
  log: ObsLog,
): Promise<DiedCause | null> {
  const swept = c.died?.causes.get(runId);
  if (swept !== undefined) return swept;
  const res = await scanRead("scope_ancillary_state", () => store.getDied(runId));
  if (res.kind === "ok") return res.value?.cause ?? null;
  if (res.kind === "gap")
    log.warn("died.marker.unreadable", { run_id: logId("run_id", runId), error: errorInfo(res.gap.error) });
  return null;
}

export interface StoppedRun {
  run_id: RunId;
  trigger?: RunStartTrigger;
}

// Runs that started after the newest ledger record, before this one, and left only their start marker.
export async function stoppedRuns(
  store: Pick<StateStore, "getRunStart">,
  listing: readonly RunListing[],
  opts: {
    own: RunId;
    ownTrigger: RunStartTrigger | undefined;
    newestRecorded: RunId | null;
    now: number;
    log: ObsLog;
  },
): Promise<StoppedRun[]> {
  const candidates = listing.filter(
    (r) =>
      r.started &&
      !r.manifest &&
      !r.post &&
      r.run_id < opts.own &&
      (opts.newestRecorded === null || r.run_id > opts.newestRecorded),
  );
  const out: StoppedRun[] = [];
  let read = 0;
  for (const r of candidates) {
    // Past the active deadline nothing is in flight.
    const old = ulidMs(r.run_id) + RUN_ACTIVE_DEADLINE_MS <= opts.now;
    let start: RunStart | null = null;
    if (read < STOPPED_MARKER_READS) {
      read += 1;
      const startRead = await scanRead("scope_ancillary_state", () => store.getRunStart(r.run_id));
      if (startRead.kind === "ok") start = startRead.value;
      else if (startRead.kind === "gap") {
        opts.log.warn("died.marker.unreadable", {
          run_id: logId("run_id", r.run_id),
          error: errorInfo(startRead.gap.error),
        });
      }
    }
    const cronJobs = opts.ownTrigger !== "break_glass" && start !== null && start.trigger !== "break_glass";
    if (!old && !cronJobs) {
      opts.log.info("died.in_flight", { run_id: logId("run_id", r.run_id), trigger: start?.trigger ?? null });
      continue;
    }
    out.push({ run_id: r.run_id, ...(start === null ? {} : { trigger: start.trigger }) });
  }
  if (candidates.length > STOPPED_MARKER_READS) {
    opts.log.warn("died.markers.truncated", {
      unread: candidates.length - STOPPED_MARKER_READS,
      budget: STOPPED_MARKER_READS,
    });
  }
  if (out.length > 0) {
    opts.log.warn("died.found", { stopped: out.map((s) => logId("run_id", s.run_id)) });
  }
  return out;
}

// Verdicts the tick gate wrote for requests dated in the current UTC day, counting only those it refused because a
// signature, a signer or a shape did not verify.
type RefusalObservation =
  | { count: number; complete: true }
  | { count: number; complete: false; reason: string; api: "s3:ListObjectsV2" | "s3:GetObject"; error: unknown };

export async function refusedRunRequests(
  store: Pick<StateStore, "listRunRequestRecords" | "getRunRequestRecord">,
  now: Date,
  signal?: AbortSignal,
): Promise<RefusalObservation> {
  const dayStart = Math.floor(now.getTime() / 86400_000) * 86400_000;
  const listed = await scanRead(
    "scope_ancillary_state",
    () =>
      store.listRunRequestRecords(
        dayStart - RUN_REQUEST_MAX_TTL_MS - 2 * FUTURE_SKEW_MS,
        MAX_DAY_RECORDS + 1,
        4,
        signal,
      ),
    { api: "s3:ListObjectsV2" },
  );
  if (listed.kind !== "ok") {
    const error = listed.kind === "gap" ? listed.gap.error : { name: "ListingUnread" };
    return { count: 0, complete: false, reason: classifyAwsError(error).code, api: "s3:ListObjectsV2", error };
  }
  const { ids, truncated, error } = listed.value;
  const records = await Promise.all(
    ids
      .slice(0, MAX_DAY_RECORDS)
      .map((id) => scanRead("scope_ancillary_state", () => store.getRunRequestRecord(id, signal))),
  );
  const count = signatureRefusals(
    records.flatMap((read) => {
      const r = read.kind === "ok" ? read.value : null;
      return r === null || Date.parse(r.decided) < dayStart
        ? []
        : [{ verdict: r.verdict, ...(r.why === undefined ? {} : { why: r.why }) }];
    }),
  );
  const unread = records.find((r) => r.kind !== "ok" || r.value === null);
  if (unread !== undefined) {
    const failure = unread.kind === "gap" ? unread.gap.error : { name: "RecordMissing" };
    return { count, complete: false, reason: classifyAwsError(failure).code, api: "s3:GetObject", error: failure };
  }
  if (truncated || ids.length > MAX_DAY_RECORDS) {
    const failure = error ?? { name: ids.length > MAX_DAY_RECORDS ? "RecordLimit" : "PaginationIncomplete" };
    return { count, complete: false, reason: classifyAwsError(failure).code, api: "s3:ListObjectsV2", error: failure };
  }
  return { count, complete: true };
}

// The run before this one, checked against its own sealed objects list (src/state/persist.ts checkRunObjects): one
// RUN_OBJECT_REWRITTEN for that run when anything it listed is missing or differs.
async function runObjectSignals(
  log: ObsLog,
  store: StateStore,
  head: RunLedgerRecord | null,
  account: AccountId,
): Promise<SelfSignal[]> {
  if (head === null || head.rc === undefined) return [];
  let check: Awaited<ReturnType<typeof checkRunObjects>>;
  try {
    check = await checkRunObjects(store, head);
  } catch (e) {
    log.warn("state.objects.unreadable", { run_id: logId("run_id", head.run_id), error: errorInfo(e) });
    return [];
  }
  if (check === null) return [];
  const problems = RUN_OBJECT_PROBLEMS.filter((p) => (check.problems[p] ?? 0) > 0);
  const objects = problems.reduce((n, p) => n + (check.problems[p] ?? 0), 0);
  log.info("state.objects.checked", {
    run_id: logId("run_id", check.run_id),
    listed: check.listed,
    checked: check.checked,
    unread: check.unread,
    spool: check.spool,
    problems,
  });
  const first = problems[0];
  if (first === undefined) return [];
  return [
    {
      code: "RUN_OBJECT_REWRITTEN",
      account,
      subject: check.run_id,
      facts: { problem: first, problems: problems.length, objects, checked: check.checked, unread: check.unread },
    },
  ];
}

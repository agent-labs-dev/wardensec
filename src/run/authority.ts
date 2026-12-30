import { createHash } from "node:crypto";
import {
  type CloudWatchLogsClient,
  DescribeLogStreamsCommand,
  GetLogEventsCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import { type IAMClient, ListRoleTagsCommand } from "@aws-sdk/client-iam";
import { GetObjectCommand, ListObjectsV2Command, ListObjectVersionsCommand, type S3Client } from "@aws-sdk/client-s3";
import {
  type EvidenceGap,
  evidenceLog,
  evidenceOf,
  foldEvidence,
  retryEvidence,
  unreadEvidence,
} from "../authority/evidence.js";
import type { RunFacts } from "../authority/kernel/caps.js";
import type { Now } from "../authority/kernel/clock.js";
import { defendOn } from "../authority/kernel/defend-on.js";
import type { FoldAlarm, FoldInput, FoldState } from "../authority/kernel/fold.js";
import {
  builtInLicenseKeys,
  EXPIRING_DAYS,
  KEYS_HORIZON_NOTICE_DAYS,
  type LicenseStatus,
  licenseKeysHorizon,
  usableLicenseKeys,
} from "../authority/kernel/licstate.js";
import { decodeLkg, encodeLkg, foldLkg, type Lkg, lkgOf, replacesLkg, stateSha256 } from "../authority/lkg.js";
import {
  type AuthorityCounts,
  authorityCounts,
  type DefendView,
  defendView,
  lkgPolicyView,
  type PolicyView,
  policyView,
  type SeenBefore,
} from "../authority/project.js";
import {
  type AuthorityRead,
  type CheckpointSource,
  type HubSource,
  type ListedObject,
  type MailboxSource,
  type ReadReport,
  readAuthority,
  type TagSource,
} from "../authority/read.js";
import {
  firstRunEvent,
  NO_RUN_FACTS,
  RUN_FACTS_PAGE_SIZE,
  type RunLedgerPort,
  readRunFactsOrNone,
} from "../authority/run-facts.js";
import { straySubject } from "../authority/stray-subject.js";
import { FoldClock, type FoldTime, foldTime } from "../authority/time.js";
import {
  baseTrust,
  MAX_OBJECT_BYTES,
  type ReleaseObjects,
  type RunningRelease,
  readTrustFacts,
  type TrustFactsReport,
} from "../authority/trust-facts.js";
import type { HubSession } from "../aws/identity.js";
import { awsDateMiddleware } from "../collectors/aws/clock.js";
import type { Finding } from "../model/finding.js";
import type { AuthorityBlock, LicenseBlock, RunLedgerRecord } from "../model/ledger.js";
import { scopeInstance, stateKeys } from "../model/manifest.js";
import type { AccountId } from "../model/primitives.js";
import { daysLeft, licenseLines } from "../notify/license.js";
import { selfCodeSpec } from "../rules/selfcodes.js";
import type { SelfSignal } from "../rules/types.js";
import type { SelfCheckReceipt } from "../selfcheck/receipt.js";
import type { StateStore } from "../state/index.js";
import type { StepContext } from "./lifecycle.js";
import { scanRead, scanReadPass } from "./scan-read.js";
import { type StaleWatch, watchScope } from "./watch-scope.js";

// The scanner's authority fold. It never stops the watch. Only a clean fold is kept as the next last known good, and
// the kept one never moves backwards.

/** The read's own deadline: well inside the scope step's 120 s wall. */
export const AUTHORITY_READ_DEADLINE_MS = 8_000;
const HUB_ROLE_NAME = "Wardensec-Hub-ReadOnly";
const LKG_MAX_BYTES = 160 * 1024 * 1024;

export interface AuthoritySources {
  readonly hub: HubSource;
  readonly mailbox: MailboxSource | null;
  readonly tags: TagSource;
  readonly checkpoint: CheckpointSource | null;
  /** Attach the `Date` reader to the clients these sources use; returns the detach. */
  readonly watch?: (clock: FoldClock) => () => void;
  /** the chained run ledger the run facts are read from; absent where this folder reads none. */
  readonly runs?: RunLedgerPort;
}

/** Where a folder reads the run ledger: the client and the ledger's log group (`config.ledger.log_group`). */
export interface RunLedgerAccess {
  readonly logs: CloudWatchLogsClient;
  readonly group: string;
}

/** the run ledger over the SDK client, for the scanner, the CLI and the console (the notary has its own). */
export function sdkRunLedger(logs: CloudWatchLogsClient, group: string, signal?: AbortSignal): RunLedgerPort {
  const opts = signal === undefined ? {} : { abortSignal: signal };
  return {
    logGroup: group,
    async streams(prefix, token) {
      const out = await scanReadPass("authority_fold", () =>
        logs.send(
          new DescribeLogStreamsCommand({
            logGroupName: group,
            logStreamNamePrefix: prefix,
            orderBy: "LogStreamName",
            descending: false,
            limit: RUN_FACTS_PAGE_SIZE,
            ...(token === null ? {} : { nextToken: token }),
          }),
          opts,
        ),
      );
      const next = out.nextToken ?? null;
      return {
        names: (out.logStreams ?? []).flatMap((x) => (x.logStreamName === undefined ? [] : [x.logStreamName])),
        next,
      };
    },
    first(stream) {
      return firstRunEvent(
        (token) =>
          scanReadPass("authority_fold", () =>
            logs.send(
              new GetLogEventsCommand({
                logGroupName: group,
                logStreamName: stream,
                startFromHead: true,
                limit: 1,
                ...(token === null ? {} : { nextToken: token }),
              }),
              opts,
            ),
          ),
        signal,
      );
    },
  };
}

/**
 * What `runsReader` answers for a history it could not read. The tag tells it from a history that proves nothing, and a
 * copy keeps it. The kernel takes no facts from an object with the tag (`checkRunFacts`).
 */
export interface UnreadRunFacts extends RunFacts {
  readonly unread: true;
}
const UNREAD_RUN_FACTS: UnreadRunFacts = Object.freeze({ ...NO_RUN_FACTS, unread: true });
const isUnread = (facts: RunFacts | null | undefined): boolean =>
  facts !== null && facts !== undefined && "unread" in facts;

/**
 * The `runs` reader readAuthority takes, from a folder's sources. readAuthority refuses the whole read for a null, and
 * an unread run history only takes the first-week wait away, so it goes in as no facts. `settleRunHistory` then takes
 * them out of the input again and says so in the report.
 */
export function runsReader(sources: Pick<AuthoritySources, "runs">, instanceId: string) {
  const port = sources.runs;
  if (port === undefined) return null;
  return async (): Promise<RunFacts | UnreadRunFacts> =>
    (await readRunFactsOrNone(port, instanceId)) ?? UNREAD_RUN_FACTS;
}

/** A read made with `runsReader`: where the run history was not read, its input has no facts and its report says so. */
export function settleRunHistory(read: AuthorityRead): AuthorityRead {
  if (!isUnread(read.input.run_facts)) return read;
  const { run_facts: _, ...input } = read.input;
  return { ...read, input, report: { ...read.report, run_facts: "unread" } };
}

export interface AuthorityRun {
  readonly bucket: string;
  readonly state: FoldState;
  /** The state Defend and the license use: the fold's own, or the last known good's while degraded. */
  readonly held: FoldState;
  readonly lkg: "kept" | "unchanged" | "held" | "none";
  readonly state_sha256: string;
  readonly counts: AuthorityCounts;
  readonly policy: PolicyView;
  readonly watch?: StaleWatch;
  readonly proposals: PolicyView;
  readonly defend: DefendView;
  readonly report: ReadReport;
  readonly skewed: boolean;
  readonly aws_answers: number;
  /** The self codes this fold raises, and whether any is critical. */
  readonly signals: readonly SelfSignal[];
  readonly alarm: boolean;
  /**
   * The instant through which this fold saw the mailbox, for the next run's `SeenBefore.at_ms`: a mailbox record whose
   * LastModified is later is new to the next fold.
   */
  readonly seen_through_ms: number | null;
  /** what this fold read, so the Defend verdict recompute can fold the keeper set at an older anchor. */
  readonly input?: FoldInput;
  /** The trusted time this fold judged at: the license's days left and dates are read against it. */
  readonly now: Now;
}

export function authorityBucket(account: string, instanceId: string, generation: number): string {
  return `wardensec-authority-${account}-${instanceId}-g${String(generation).padStart(2, "0")}`;
}

type Watchable = { middlewareStack: { add(m: unknown, o: unknown): void; remove(name: string): boolean } };

// The SDK sources on the hub session: the authority bucket and the hub role's tags.
export function sdkSources(
  s3: S3Client,
  iam: IAMClient,
  bucket: string,
  signal: AbortSignal,
  runLedger?: RunLedgerAccess,
): AuthoritySources {
  const ms = (d: Date | undefined): number => (d instanceof Date ? d.getTime() : -1);
  const hub: HubSource = {
    async listVersions(after) {
      const [key, version] = after === null ? [undefined, undefined] : (JSON.parse(after) as [string, string]);
      const out = await scanReadPass("authority_fold", () =>
        s3.send(
          new ListObjectVersionsCommand({
            Bucket: bucket,
            ...(key === undefined ? {} : { KeyMarker: key, VersionIdMarker: version }),
          }),
          { abortSignal: signal },
        ),
      );
      const objects: ListedObject[] = [
        ...(out.Versions ?? []).map((v) => ({
          key: v.Key ?? "",
          version_id: v.VersionId ?? "",
          lm: ms(v.LastModified),
          size: v.Size ?? -1,
          etag: v.ETag ?? "",
          storage_class: v.StorageClass ?? "",
          delete_marker: false,
        })),
        ...(out.DeleteMarkers ?? []).map((d) => ({
          key: d.Key ?? "",
          version_id: d.VersionId ?? "",
          lm: ms(d.LastModified),
          size: 0,
          etag: "",
          storage_class: "STANDARD",
          delete_marker: true,
        })),
      ];
      const next =
        out.IsTruncated === true && out.NextKeyMarker !== undefined
          ? JSON.stringify([out.NextKeyMarker, out.NextVersionIdMarker ?? ""])
          : out.IsTruncated === true
            ? "\u0000truncated-without-marker"
            : null;
      return { objects, next };
    },
    async getObject(key, version_id, maxBytes) {
      const out = await scanReadPass("authority_fold", () =>
        s3.send(new GetObjectCommand({ Bucket: bucket, Key: key, VersionId: version_id }), {
          abortSignal: signal,
        }),
      );
      if (out.ContentLength === undefined || out.ContentLength > maxBytes || out.Body === undefined) {
        throw new RangeError("object too large or empty");
      }
      const bytes = await out.Body.transformToByteArray();
      return {
        bytes,
        ...(out.ObjectLockMode === undefined
          ? {}
          : {
              retention: {
                mode: out.ObjectLockMode,
                retain_until_ms: out.ObjectLockRetainUntilDate?.getTime() ?? null,
              },
            }),
      };
    },
  };
  const tags: TagSource = {
    async roleTags() {
      const out = await scanReadPass("authority_fold", () =>
        iam.send(new ListRoleTagsCommand({ RoleName: HUB_ROLE_NAME }), { abortSignal: signal }),
      );
      if (out.IsTruncated === true) throw new RangeError("tags truncated");
      const t: Record<string, string> = {};
      for (const tag of out.Tags ?? []) if (tag.Key !== undefined && tag.Value !== undefined) t[tag.Key] = tag.Value;
      return t;
    },
  };
  return {
    hub,
    mailbox: null,
    tags,
    checkpoint: null,
    ...(runLedger === undefined ? {} : { runs: sdkRunLedger(runLedger.logs, runLedger.group, signal) }),
    watch: (clock) => {
      const name = "wardenAuthorityDate";
      const attached: Watchable[] = [];
      for (const [client, service] of [
        [s3, "s3"],
        [iam, "other"],
      ] as const) {
        const c = client as unknown as Watchable;
        try {
          c.middlewareStack.add(awsDateMiddleware(clock, service), { step: "deserialize", priority: "low", name });
          attached.push(c);
        } catch {
          // Already attached by a fold that has not detached: its readings go to that fold's clock.
        }
      }
      return () => {
        for (const c of attached) c.middlewareStack.remove(name);
      };
    },
  };
}

/**
 * The release bucket read with an SDK session (scanner, CLI and console): GetObject and ListObjectsV2 only, on the
 * bucket's owner.
 */
export function sdkReleaseObjects(
  s3: S3Client,
  bucket: string,
  owner: string,
  signal: AbortSignal,
  _requireCompleteListing = false,
): ReleaseObjects {
  return {
    async get(key) {
      try {
        const out = await scanReadPass("authority_fold", () =>
          s3.send(new GetObjectCommand({ Bucket: bucket, Key: key, ExpectedBucketOwner: owner }), {
            abortSignal: signal,
          }),
        );
        if (out.ContentLength === undefined || out.ContentLength > MAX_OBJECT_BYTES || out.Body === undefined) {
          throw new RangeError("object too large or empty");
        }
        return await out.Body.transformToByteArray();
      } catch (e) {
        if ((e as { name?: unknown })?.name === "NoSuchKey") return null;
        throw e;
      }
    },
    async list(prefix) {
      const out: { key: string; lm: number }[] = [];
      let token: string | undefined;
      for (let page = 0; page < 10; page++) {
        const r = await retryEvidence(() =>
          scanReadPass("authority_fold", () =>
            s3.send(
              new ListObjectsV2Command({
                Bucket: bucket,
                Prefix: prefix,
                ExpectedBucketOwner: owner,
                ...(token === undefined ? {} : { ContinuationToken: token }),
              }),
              { abortSignal: signal },
            ),
          ),
        );
        for (const c of r.Contents ?? []) {
          if (c.Key !== undefined) out.push({ key: c.Key, lm: c.LastModified?.getTime() ?? 0 });
        }
        if (r.IsTruncated !== true) return out;
        if (!r.NextContinuationToken || r.NextContinuationToken === token) break;
        token = r.NextContinuationToken;
      }
      throw new Error("release evidence listing was incomplete");
    },
  };
}

/** The trust-facts report as closed log fields; `unread` for every part when the read did not finish. */
export function trustFactsFields(r: TrustFactsReport | null) {
  return {
    release_txt: r?.release_txt ?? "unread",
    params: r?.params ?? "unread",
    guards: r?.guards ?? "unread",
    derived: r?.derived ?? 0,
    capped: r?.capped ?? false,
    unread: r?.unread ?? 0,
  };
}

function withDeadline<T>(work: Promise<T>, ms: number, controller: AbortController): Promise<T | null> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<null>((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve(null);
    }, ms);
  });
  return Promise.race([work, late]).finally(() => clearTimeout(timer));
}

async function readLkg(store: StateStore, key: string, expect: Parameters<typeof decodeLkg>[1]): Promise<Lkg | null> {
  const res = await scanRead("authority_fold", async () => decodeLkg(await store.getBytes(key, LKG_MAX_BYTES), expect));
  return res.kind === "ok" ? res.value : null;
}

export interface AuthorityPhaseInput {
  readonly ctx: StepContext;
  readonly hub: HubSession;
  readonly store: StateStore;
  readonly sources: (signal: AbortSignal) => AuthoritySources;
  readonly seen: SeenBefore | null;
  readonly clock?: FoldClock;
  readonly deadlineMs?: number;
  /** This scanner's own release and kernel, once the release carries them; unknown until then. */
  readonly release?: RunningRelease;
  /** The release bucket, read with the scanner's own session: the trust facts the fold judges releases by. */
  readonly releaseObjects?: (signal: AbortSignal) => ReleaseObjects;
}

/** One read and fold of the authority ledger: what the scope step and the tick gate share. */
export interface ReadFold {
  readonly input: FoldInput;
  readonly report: ReadReport;
  readonly state: FoldState;
  readonly read: AuthorityRead | null;
  readonly time: FoldTime;
  /** What the release trust facts held; null when they were not read. */
  readonly facts: TrustFactsReport | null;
  /** The sources had a mailbox to read. */
  readonly has_mailbox: boolean;
}

export interface ReadFoldInput {
  readonly account: string;
  readonly instance_id: string;
  readonly generation: number;
  readonly sources: (signal: AbortSignal) => AuthoritySources;
  readonly clock?: FoldClock;
  readonly deadlineMs?: number;
  readonly release?: RunningRelease;
  readonly releaseObjects?: (signal: AbortSignal) => ReleaseObjects;
}

/** Reads the ledger to its deadline and folds it at trusted time. Never throws for anything AWS does. */
export async function readAndFold(i: ReadFoldInput): Promise<ReadFold> {
  const bucket = authorityBucket(i.account, i.instance_id, i.generation);
  const clock = i.clock ?? new FoldClock();
  const controller = new AbortController();
  const sources = i.sources(controller.signal);
  const detach = sources.watch?.(clock) ?? (() => undefined);
  let read: AuthorityRead | null;
  let facts: TrustFactsReport | null = null;
  let gaps: readonly EvidenceGap[] = [];
  try {
    read = await withDeadline(
      (async () => {
        // The trust facts are read beside the ledger, under the same deadline; the reader never throws.
        const objects = i.releaseObjects?.(controller.signal) ?? null;
        const [t, listed] = await Promise.all([
          readTrustFacts(objects, i.release),
          readAuthority({
            hub: sources.hub,
            mailbox: sources.mailbox,
            tags: sources.tags,
            checkpoint: sources.checkpoint,
            bucket: { name: bucket, generation: i.generation },
            sts_account_id: i.account,
            trust: baseTrust(i.release),
            runs: runsReader(sources, i.instance_id),
            runLogGroup: sources.runs?.logGroup,
          }),
        ]);
        const r = settleRunHistory(listed);
        facts = t.report;
        gaps = [...(t.report.gaps ?? []), ...(r.report.evidence_gaps ?? [])];
        return { ...r, input: { ...r.input, trust: t.trust } };
      })(),
      i.deadlineMs ?? AUTHORITY_READ_DEADLINE_MS,
      controller,
    );
  } finally {
    detach();
  }
  const input: FoldInput =
    read?.input ??
    ({
      hub: null,
      mailbox: null,
      trust: baseTrust(i.release),
      sts_account_id: i.account,
      commitments: { genesis: "unread", recovery: "unread" },
      bucket: { name: bucket, generation: i.generation },
      checkpoint: null,
    } as const);
  const report: ReadReport = read?.report ?? {
    versions: 0,
    mailbox: 0,
    fetched: 0,
    bytes: 0,
    capped: null,
    unread: ["hub"],
    unfetched: 0,
    retention_short: [],
  };
  const time = foldTime(clock);
  const state = foldEvidence(input, time.now, gaps);
  return {
    input: unreadEvidence(input, evidenceOf(state)),
    report,
    state,
    read,
    time,
    facts,
    has_mailbox: sources.mailbox !== null,
  };
}

/**
 * Whether Defend is on by a fresh read and fold of the ledger; null when that read failed or folded degraded. The run's
 * own fold is from its start, and the install service deploys Defend's stacks after the readback lands.
 */
export async function defendOnNow(i: ReadFoldInput): Promise<boolean | null> {
  const f = await readAndFold(i);
  return f.read === null || f.state.degraded !== null ? null : defendOn(f.state);
}

export function readWatchLkg(store: StateStore, input: FoldInput): Promise<Lkg | null> {
  return readLkg(store, stateKeys.authorityLkg(store.scope), {
    instance_id: scopeInstance(store.scope),
    generation: input.bucket.generation,
    bucket: input.bucket.name,
  });
}

/** This scanner's last known good, folded over the current read; null when none is kept or it does not decode. */
export async function heldLkg(
  store: StateStore,
  f: ReadFold,
  instance_id: string,
  generation: number,
): Promise<FoldState | null> {
  const bucket = f.input.bucket.name;
  const stored = await readLkg(store, stateKeys.authorityLkg(store.scope), {
    instance_id,
    generation,
    bucket,
  });
  return stored === null ? null : foldLkg(stored, f.input, f.time.now);
}

/** Reads, folds, keeps or holds the last known good, and projects. Never throws for anything AWS does. */
export async function authorityPhase(i: AuthorityPhaseInput): Promise<AuthorityRun> {
  const config = i.ctx.run.config.config;
  const generation = config.authority.generation;
  const f = await readAndFold({
    account: i.hub.account,
    instance_id: config.instance_id,
    generation,
    sources: i.sources,
    ...(i.clock === undefined ? {} : { clock: i.clock }),
    ...(i.deadlineMs === undefined ? {} : { deadlineMs: i.deadlineMs }),
    ...(i.release === undefined ? {} : { release: i.release }),
    ...(i.releaseObjects === undefined ? {} : { releaseObjects: i.releaseObjects }),
  });
  const { input, report, state, read, facts } = f;
  const bucket = input.bucket.name;
  const t = f.time;
  // Did this fold see every mailbox record there was? Only then may the next run treat older records as seen.
  const sawMailbox =
    state.degraded === null &&
    f.has_mailbox &&
    read !== null &&
    !report.unread.includes("mailbox") &&
    report.capped === null &&
    report.unfetched === 0;
  const seenThrough = sawMailbox
    ? t.now.early - (i.deadlineMs ?? AUTHORITY_READ_DEADLINE_MS) - 1000
    : (i.seen?.at_ms ?? null);

  const lkgKey = stateKeys.authorityLkg(i.store.scope);
  const binding = { instance_id: config.instance_id, generation, bucket };
  const stored = await readLkg(i.store, lkgKey, binding);
  let held = state;
  let lkg: AuthorityRun["lkg"] = "none";
  if (state.degraded !== null) {
    if (stored !== null) {
      held = foldLkg(stored, input, t.now);
      lkg = "held";
    }
  } else {
    const candidate = lkgOf(input, state, t.now);
    if (candidate !== null && replacesLkg(stored, candidate)) {
      try {
        await i.store.putBytes(lkgKey, encodeLkg(candidate), "application/json");
        lkg = "kept";
      } catch {
        lkg = stored === null ? "none" : "unchanged";
      }
    } else if (stored !== null) {
      lkg = "unchanged";
    }
  }

  const signals = [
    ...authoritySignals(state, report, t.skewed, i.seen, i.hub.account, i.release !== undefined),
    ...(licenseKnown(state, lkg) ? licenseSignals(held.license, t.now, i.hub.account, releaseKeysHorizon()) : []),
  ];
  const watch = watchScope(
    state,
    input,
    t.now.early,
    stored,
    evidenceOf(state),
    f.read?.observedHub ?? f.read?.input.hub ?? null,
  );
  const run: AuthorityRun = Object.freeze({
    bucket,
    state,
    held,
    lkg,
    state_sha256: stateSha256(state),
    counts: authorityCounts(state, t.now, i.seen),
    policy: policyView(state),
    ...(watch ? { watch } : {}),
    proposals: lkgPolicyView(state, held === state ? null : held),
    defend: defendView(held, t.now),
    report,
    skewed: t.skewed,
    aws_answers: t.aws_answers,
    signals,
    alarm: signals.some((x) => selfCodeSpec(x.code).band[0] === "critical"),
    seen_through_ms: seenThrough,
    now: t.now,
    input,
  });
  i.ctx.log.info("authority.fold", {
    status: state.status,
    degraded: state.degraded,
    head_seq: state.head?.seq ?? null,
    epoch: state.epoch,
    alarms: state.alarms.length,
    strays: state.strays.length,
    tampered: state.tampered.length,
    refused: state.refused.length,
    lkg,
    capped: report.capped,
    unread: report.unread.length,
    // whether the first-week baseline had run facts to go on, and whether its window is open.
    run_facts: report.run_facts ?? "none",
    baseline_open: state.baseline?.open ?? false,
    skewed: t.skewed,
    aws_answers: t.aws_answers,
    // what the release trust facts held, in closed words; null when this scanner does not know its release.
    trust: i.release === undefined ? null : trustFactsFields(facts),
    ...(watch
      ? {
          evidence: evidenceLog(watch.evidence),
          watch_scope: watch.projection ? ("stale" as const) : ("core" as const),
          watch_verified_at_ms: watch.projection?.verifiedAt ?? null,
        }
      : {}),
  });
  return run;
}

// ---------------------------------------------------------------------------------------------------------------
//
// self codes, the run record's blocks, and what the previous record had seen.

const short = (text: string): string => createHash("sha256").update(text).digest("hex").slice(0, 16);
const LOCK_CLASSES: ReadonlySet<string> = new Set(["access", "root", "defend", "quiet", "quiet.narrow"]);

// A finding's subject: a position, or a digest of what an attacker could have named. Never the text itself.
function alarmSubject(state: FoldState, a: FoldAlarm): string {
  if (a.code === "AUTHORITY_STRAY" && a.index !== undefined) {
    const x = state.strays[a.index];
    if (x !== undefined) return straySubject(x);
  }
  if (a.code === "AUTHORITY_TAMPERED" && a.index !== undefined) {
    const x = state.tampered[a.index];
    if (x !== undefined) return `version-${short(`${x.key}\n${x.version_id}`)}`;
  }
  if (a.credential_id !== undefined) return `key-${short(a.credential_id)}`;
  if (a.seq !== undefined) return `r${a.seq}`;
  return "ledger";
}

function isNew(seq: number | null, lm: number, seen: SeenBefore | null): boolean {
  if (seen === null) return true;
  return seq !== null ? seen.head_seq === null || seq > seen.head_seq : seen.at_ms === null || lm > seen.at_ms;
}

/** The self codes one fold raises (drift, never posture). */
export function authoritySignals(
  state: FoldState,
  report: ReadReport,
  skewed: boolean,
  seen: SeenBefore | null,
  account: AccountId,
  releaseKnown: boolean,
): SelfSignal[] {
  const out: SelfSignal[] = [];
  const keys = new Set<string>();
  const push = (s: SelfSignal): void => {
    const k = `${s.code}\n${s.subject ?? ""}`;
    if (keys.has(k)) return;
    keys.add(k);
    out.push(s);
  };
  for (const a of state.alarms) {
    // A folder that does not know its own release cannot tell adopted trust from its own: proof or silence.
    if (a.code === "RELEASE_NOT_ADOPTED" && !releaseKnown) continue;
    // AUTHORITY_GENESIS (info) is raised once: by the first run that sees position 0 after a run that recorded none
    // (the scanner watches before genesis, flow G step 3).
    if (a.code === "AUTHORITY_GENESIS") {
      if (seen === null || seen.head_seq !== null) continue;
      push({ code: a.code, account, subject: "r0", facts: { carried: (a.carried ?? []).join("+") || "none" } });
      continue;
    }
    if (a.code === "AUTHORITY_NEW_GENERATION" && a.head !== undefined) {
      push({ code: a.code, account, subject: "r0", facts: { head: a.head } });
      continue;
    }
    push({ code: a.code, account, subject: alarmSubject(state, a) });
  }
  for (const seq of report.retention_short) {
    push({ code: "AUTHORITY_TAMPERED", account, subject: `retention-r${seq}`, facts: { why: "retention" } });
  }
  for (const d of state.decisions) {
    if (d.status !== "locked" || !LOCK_CLASSES.has(d.cls)) continue;
    push({
      code: "AUTHORITY_PENDING_LOCKED",
      account,
      subject: d.seq === null ? `m-${d.body_sha256.slice(0, 16)}` : `r${d.seq}`,
      facts: { class: d.cls },
    });
  }
  for (const f of state.freezes) {
    if (f.in_force) push({ code: "KEEPER_KEY_FROZEN", account, subject: `key-${short(f.credential_id)}` });
  }
  for (const r of state.refused) {
    if (!isNew(r.seq, r.lm, seen)) continue;
    push({
      code: "AUTHORITY_REFUSED",
      account,
      subject: r.seq === null ? `m-${r.body_sha256.slice(0, 16)}` : `r${r.seq}`,
      facts: { reason: r.reason },
    });
  }
  if (skewed) push({ code: "CLOCK_SKEW", account, subject: "authority-fold" });
  return out;
}

/**
 * Whether this run's fold answers the records waiting out a lock: a clean fold of a fresh read does; no fold, or one held
 * degraded on its last known good, does not, so a waiting record held open is kept UNOBSERVED, never resolved.
 */
export function authorityReceipts(run: Pick<AuthorityRun, "state"> | null): SelfCheckReceipt[] {
  const whole = run !== null && run.state.degraded === null;
  const sentence = whole
    ? null
    : "Warden could not fold the signed ledger cleanly this run, so whether a record is still waiting out its lock is not known.";
  return (["AUTHORITY_PENDING_LOCKED", "AUTHORITY_SOLO_PENDING"] as const).map((code) => ({
    code,
    status: whole ? "complete" : "unobserved",
    sentence,
  }));
}

/** Whether a board holds a record waiting out a lock, which only a fold can answer. */
export function holdsWaiting(findings: readonly Pick<Finding, "rule_id" | "facts" | "state">[]): boolean {
  return findings.some(
    (f) =>
      f.rule_id === "V-025" &&
      f.state !== "RESOLVED" &&
      (f.facts.code === "AUTHORITY_PENDING_LOCKED" || f.facts.code === "AUTHORITY_SOLO_PENDING"),
  );
}

/**
 * The waiting-record receipts a run files: where a fold ran, or a board holds a waiting record. An install with no
 * authority source raises none and has none to answer.
 */
export function waitingReceipts(
  run: Pick<AuthorityRun, "state"> | null,
  held: readonly Pick<Finding, "rule_id" | "facts" | "state">[],
): SelfCheckReceipt[] {
  return run !== null || holdsWaiting(held) ? authorityReceipts(run) : [];
}

/** What the previous run's record had seen of the ledger, for `refused_new` and AUTHORITY_REFUSED. */
// `at_ms` is the instant the previous FOLD saw the mailbox through, recorded by that fold; never the record's
// `finished`, which is stamped minutes later at persist and would hide a record dropped in between.
export function seenFrom(head: RunLedgerRecord | null | undefined): SeenBefore | null {
  if (head?.authority === undefined) return null;
  const through = head.authority.seen_through;
  const at = through === null ? Number.NaN : Date.parse(through);
  return { head_seq: head.authority.head_seq, at_ms: Number.isFinite(at) ? at : null };
}

const isoSeconds = (ms: number): string =>
  new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

/** The run record's `authority` block. */
export function authorityBlock(run: AuthorityRun, generation: number): AuthorityBlock {
  const s = run.state;
  return {
    generation,
    genesis_hash: s.install?.genesis_hash ?? null,
    epoch: s.epoch,
    head_seq: s.head?.seq ?? null,
    head_hash: s.head?.hash ?? null,
    state_sha256: run.state_sha256,
    applied: s.decisions.filter((d) => d.status === "applied").length,
    refused: s.refused.length,
    strays: s.strays.length,
    degraded: s.degraded,
    alarm: run.alarm,
    lkg: run.lkg,
    keepers: run.counts.keepers,
    credentials_by_state: { ...run.counts.credentials_by_state },
    pending: { ...run.counts.pending },
    active_quiet: run.counts.active_quiet,
    nearest_quiet_expiry: run.counts.nearest_quiet_expiry,
    refused_new: run.counts.refused_new,
    frozen: run.counts.frozen,
    seen_through: run.seen_through_ms === null ? null : isoSeconds(run.seen_through_ms),
  };
}

/** The run record's `license` block: the license Defend and the license gate use (the LKG's while degraded). */
export function licenseBlock(run: AuthorityRun): LicenseBlock {
  const l = run.held.license;
  return {
    state: l.state,
    ...(l.reason === undefined ? {} : { reason: l.reason }),
    ...(l.license === undefined
      ? {}
      : { license_id: l.license.license_id, kid: l.license.kid, expires_at: l.license.expires_at }),
  };
}

// ---------------------------------------------------------------------------------------------------------------
//
// the license findings and the license line ("Where the state is shown").

const DAY_MS = 86_400_000;
/** LICENSE_EXPIRING opens anew at each of these many days left. */
export const LICENSE_EXPIRING_STEPS = [1, 7, 14, EXPIRING_DAYS] as const;

/**
 * Whether the run knows the license it holds: a clean fold, or a degraded one holding its last known good. A fold that
 * read nothing and holds nothing knows nothing, and "unlicensed" would be a claim it cannot make.
 */
function licenseKnown(state: FoldState, lkg: AuthorityRun["lkg"]): boolean {
  return state.degraded === null || lkg === "held";
}

/** This release's key horizon (the latest issue date its keys can vouch for), or null when the list is unusable. */
function releaseKeysHorizon(): number | null {
  const keys = usableLicenseKeys(builtInLicenseKeys());
  return keys === null ? null : licenseKeysHorizon(keys);
}

/**
 * How many days before its expiry a license is worth a notice: the lesser of EXPIRING_DAYS and a third of its term
 * (from not_before to expires_at), so a short license is not "expiring soon" from its first day, and never less than
 * one day, so a license shorter than three days still warns on its last. A term that cannot be read keeps
 * EXPIRING_DAYS.
 */
function warnDays(status: LicenseStatus): number {
  const from = Date.parse(status.license?.not_before ?? "");
  const to = Date.parse(status.license?.expires_at ?? "");
  if (!Number.isFinite(from) || !Number.isFinite(to) || to <= from) return EXPIRING_DAYS;
  return Math.max(1, Math.min(EXPIRING_DAYS, Math.floor((to - from) / DAY_MS / 3)));
}

/** The license findings for one held status. */
export function licenseSignals(
  status: LicenseStatus,
  now: Now,
  account: AccountId,
  horizonMs: number | null,
): SelfSignal[] {
  const out: SelfSignal[] = [];
  if (status.state === "invalid") {
    out.push({ code: "LICENSE_INVALID", account, subject: "license", facts: { reason: status.reason ?? "malformed" } });
  }
  if (status.state === "expiring") {
    const left = daysLeft(status, now) ?? 1;
    if (left <= warnDays(status)) {
      const step = LICENSE_EXPIRING_STEPS.find((d) => left <= d) ?? EXPIRING_DAYS;
      out.push({ code: "LICENSE_EXPIRING", account, subject: `expiring-${step}` });
    }
  }
  if (horizonMs !== null && now.early >= horizonMs - KEYS_HORIZON_NOTICE_DAYS * DAY_MS) {
    out.push({ code: "LICENSE_KEYS_HORIZON", account, subject: "license-keys" });
  }
  return out;
}

/** The license line this run's digest, e-mail and webhook carry: none when valid, or when the run does not know. */
export function runLicenseLines(run: AuthorityRun | null): string[] {
  if (run === null || !licenseKnown(run.state, run.lkg)) return [];
  return licenseLines(run.held.license, run.now);
}

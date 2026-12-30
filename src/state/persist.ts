import { createHash } from "node:crypto";
import { EmberScan } from "../embers/scan.js";
import { parseUnknown } from "../json/parse.js";
import { obs as rootLog } from "../log.js";
import type { AccountReads } from "../model/account-reads.js";
import {
  type AccusedKey,
  AgentMemory,
  type CodeOnlyMark,
  carryAccused,
  carryCodeOnly,
  encodeAgentMemory,
  MEMORY_LIMITS,
} from "../model/agent-memory.js";
import type { BehavioralAggregates } from "../model/aggregates.js";
import { wardenCode } from "../model/errors.js";
import type { EvidenceRecord } from "../model/evidence.js";
import { NOT_PUSHED, type PushRecord, type PushStatus, type RunLedgerRecord, RunObjectsList } from "../model/ledger.js";
import {
  type SnapshotManifest,
  scopeProfile,
  stateKeys,
  type TrustedKey,
  type TrustedState,
} from "../model/manifest.js";
import type { IsoDateTime, RunId, Sha256Hex } from "../model/primitives.js";
import type { ReadManagement } from "../model/read-management.js";
import { type ResolvedIndex, RevocationHistory } from "../model/resolved.js";
import { ScopedHistory } from "../model/scoped-history.js";
import type { Proposal } from "../normalise/known-good-proposals.js";
import { type CountersBrokenReason, writeCounters } from "../obs/counters.js";
import { errorInfo } from "../obs/errors.js";
import { logId } from "../obs/fields.js";
import type { ObsLog } from "../obs/log.js";
import { type DiedRun, encodeTelemetry, type RunTelemetry } from "../obs/telemetry.js";
import { type DashboardHistory, type DashboardInput, STOPPED_RUN_STATE } from "../render/dashboard-types.js";
import { putDashboardProposals } from "./dashboard-proposals.js";
import { isStateError, StateError } from "./errors.js";
import type { Ledger, LedgerWriteResult } from "./ledger.js";
import { ulidTime } from "./manifest.js";
import { objectsListBytes, type RunObjectEntry } from "./rc.js";
import {
  type FindingsBoard,
  HTML_CONTENT_TYPE,
  type ListedObject,
  OBJECTS_LIST_MAX_BYTES,
  type PostRecord,
  type Snapshot,
  type StateStore,
  type VersionedPut,
  type WriteOnceOutcome,
  type WriteOnceSink,
} from "./s3.js";

// Order: (a) snapshot, findings, aggregates, cited evidence; (b) manifest; (b') board; (c) post; (d) post record;
// (d') objects list; (e) ledger record; (f) ledger head. A state write failure degrades the run and the digest still
// posts; a post failure is FAILED_POST and the ledger still records it, so the dead-man counts an unread run.
// Counters and telemetry never degrade the run (observability is not in the trust path) except a refused overwrite.
// Run objects are write-once (s3.ts putBytesOnce); the ledger record seals the objects list's SHA-256, so a later
// rewrite of a listed object is RUN_OBJECT_REWRITTEN on the next run (checkRunObjects).

// About a year of daily runs, newest last.
export const DASHBOARD_HISTORY_MAX = 400;

export type DashboardRunSummary = DashboardHistory["runs"][number];

export interface DashboardWrite {
  index: Uint8Array;
  run: Uint8Array;
  // stateKeys.dashboardRun; the store refuses one outside the instance prefix.
  run_key: string;
  summary: DashboardRunSummary;
  // The console renders from it. Written before the pages.
  input?: DashboardInput;
  // List this run's copy of `input` with the run objects, unless persist meets a fault of its own: the next run then
  // believes what it says of a refused report.
  seal_input?: boolean;
  account_reads?: AccountReads;
  proposals?: readonly Proposal[];
  proposalGeneration?: number;
  read_management?: ReadManagement;
  // SnapshotManifest.set_aside: their history entries are marked stopped, matching the ledger.
  set_aside?: readonly RunId[];
}

export interface PostResult {
  push_status: PushStatus;
  attempts: number;
  payloads: number;
  // src/run/push.ts. Absent from a result the runner synthesised rather than gated.
  push?: PushRecord;
  notice_published?: number;
  notice_held?: number;
  notice_subscriptions?: PostRecord["notice_subscriptions"];
  full_baseline?: PostRecord["full_baseline"];
}

export interface PersistPlan {
  snapshot: Snapshot;
  ember_scan?: EmberScan;
  board: FindingsBoard;
  scoped_history?: ScopedHistory;
  aggregates: BehavioralAggregates;
  revocations?: RevocationHistory;
  // model/resolved.ts: read by the next run in place of a board walk.
  resolved_index: ResolvedIndex;
  evidence: readonly EvidenceRecord[];
  manifest: SnapshotManifest;
  digest_sha256: Sha256Hex;
  // Absent when digest.dashboard is false or the render stage could not build it.
  dashboard?: DashboardWrite;
  // Step (c): delivery failures come back as a status, not a throw.
  post: () => Promise<PostResult>;
  // Already hashed spool-bucket objects; listed with `bucket: "spool"`, never read or written here.
  spool_objects?: readonly RunObjectEntry[];
  // Written once and listed, so the record's seal binds the bytes the next runs read.
  agent_memory?: AgentMemory;
  // The trusted run's bindings: each trusted write is bound by its S3 version; a failed one keeps the prior binding.
  trusted_prior?: TrustedState;
  // Write-once objects written before this step (the freeze seal's rules checkpoint); listed like the rest.
  early_objects?: readonly (RunObjectEntry & { refused?: boolean })[];
  // Absent, `counters` and `telemetry` are skipped. Persist fills footprint.objects_written/bytes_written first.
  obs?: PersistObs;
  // Step (e): sealed over `objects`, the exact list bytes (state/rc.ts sealRun); `written` feeds `obs.gap`.
  ledgerRecord: (
    post: PostResult,
    posted_at: IsoDateTime,
    objects: Uint8Array,
    written: { counters: boolean; telemetry: boolean; telemetry_sha256?: string | null },
  ) => RunLedgerRecord;
}

export interface PersistObs {
  telemetry: RunTelemetry;
  died_won: readonly DiedRun[];
}

export interface PersistDeps {
  store: StateStore;
  ledger: Ledger;
  log?: ObsLog;
  clock?: () => Date;
  // Pre-commit cancellation signal: stops before writing the manifest; once manifest write begins, the commit settles.
  signal?: AbortSignal;
  // Invoked once putManifest begins (after the final pre-commit abort check).
  onCommitStart?: () => void;
  // Invoked as soon as both manifest and ledger record have landed, before optional projections and the head mirror.
  onCommitted?: (committed: { manifest: SnapshotManifest; ledger: RunLedgerRecord }) => void;
  // Invoked once the commit section (manifest through ledger write) finishes, whether the ledger landed or failed.
  onCommitEnd?: () => void;
}

export type PersistStep =
  | "snapshot"
  | "findings"
  | "aggregates"
  | "resolved_index"
  | "agent_memory"
  | "evidence"
  | "counters"
  | "telemetry"
  | "manifest"
  | "dashboard"
  | "post"
  | "post_record"
  | "objects"
  | "ledger"
  | "head";

export type PersistStepStatus = "DONE" | "IDEMPOTENT" | "FAILED" | "SKIPPED";

export type PersistCode =
  | "STATE_WRITE_FAILED"
  | "STATE_OVERWRITE_REFUSED"
  | "DASHBOARD_WRITE_FAILED"
  | "AGENT_MEMORY_WRITE_FAILED"
  | "COUNTERS_WRITE_FAILED"
  | "COUNTERS_BROKEN"
  | "TELEMETRY_WRITE_FAILED"
  | "FAILED_POST"
  | "LEDGER_WRITE_FAILED"
  | "LEDGER_MISMATCH"
  | "LEDGER_HEAD_STALE";

// Codes that name a step without degrading the run: the board is optional, counters and telemetry have own codes.
export const DASHBOARD_WRITE_FAILED: PersistCode = "DASHBOARD_WRITE_FAILED";
export const NON_DEGRADING_CODES: ReadonlySet<PersistCode> = new Set<PersistCode>([
  DASHBOARD_WRITE_FAILED,
  // A convenience to the next runs; a refused overwrite is still STATE_OVERWRITE_REFUSED.
  "AGENT_MEMORY_WRITE_FAILED",
  "COUNTERS_WRITE_FAILED",
  "COUNTERS_BROKEN",
  "TELEMETRY_WRITE_FAILED",
]);

export function degradingCodes(codes: readonly PersistCode[]): PersistCode[] {
  return codes.filter((c) => !NON_DEGRADING_CODES.has(c));
}

export interface PersistOutcome {
  steps: Record<PersistStep, PersistStepStatus>;
  // In attempt order; a fixture asserts it.
  order: PersistStep[];
  codes: PersistCode[];
  post: PostResult;
  post_record: PostRecord | null;
  ledger: LedgerWriteResult | null;
  ledger_record: RunLedgerRecord | null;
  // Built whether or not its own put landed: the record seals what the run wrote either way.
  objects: readonly RunObjectEntry[];
  objects_list: Uint8Array;
  // The counters carry: previous file, files passed over, why broken. null when skipped or failed.
  counters: {
    prev_run_id: RunId | null;
    skipped: number;
    broken: CountersBrokenReason | null;
  } | null;
  // Carried by the ledger's obs block; null when not written.
  telemetry: { bytes: number; sha256: string } | null;
  degraded: boolean;
  post_failed: boolean;
}

export const PERSIST_ORDER: readonly PersistStep[] = [
  "snapshot",
  "findings",
  "aggregates",
  "resolved_index",
  "agent_memory",
  "evidence",
  "counters",
  "telemetry",
  "manifest",
  "dashboard",
  "post",
  "post_record",
  "objects",
  "ledger",
  "head",
];

// Newest last, one entry per run_id, capped. A set-aside run is marked STOPPED_RUN_STATE (an empty entry if none).
export function appendHistory(
  history: DashboardHistory | null,
  summary: DashboardRunSummary,
  setAside: readonly RunId[] = [],
): DashboardHistory {
  const aside = new Set(setAside);
  const kept = (history?.runs ?? [])
    .filter((r) => r.run_id !== summary.run_id)
    .map((r) => (aside.has(r.run_id) ? { ...r, state: STOPPED_RUN_STATE } : r));
  const known = new Set(kept.map((r) => r.run_id));
  const entered = setAside
    .filter((id) => !known.has(id) && id < summary.run_id)
    .map((id) => stoppedSummary(id, summary.run_id));
  const runs = [...kept, ...entered];
  // ULIDs order by time.
  if (entered.length > 0) runs.sort((a, b) => (a.run_id < b.run_id ? -1 : a.run_id > b.run_id ? 1 : 0));
  return {
    schema_version: 1,
    runs: [...runs, summary].slice(-DASHBOARD_HISTORY_MAX),
  };
}

// Nothing counted plus a coverage line saying why: zeros alone would read as a run that looked and found nothing.
export function stoppedSummary(runId: RunId, setAsideBy: RunId): DashboardRunSummary {
  const zero = {
    new: 0,
    changed: 0,
    reopened: 0,
    resolved: 0,
    open_critical: 0,
    open_high: 0,
    unobserved: 0,
    suppressed: 0,
  };
  return {
    run_id: runId,
    started: ulidTime(runId).toISOString(),
    state: STOPPED_RUN_STATE,
    layout: "none",
    counts: zero,
    model: {
      asked: 0,
      verified: 0,
      disputed: 0,
      unsettled: 0,
      calls: 0,
      usd: 0,
    },
    coverage_line: `Stopped after writing its manifest, before the ledger recorded it; set aside by run ${setAsideBy}. Not a baseline.`,
  };
}

// A run with no report has nothing to send: NO_DIGEST is the refusal again, and any other degrading code is a fault.
function onlyReportMissing(codes: ReadonlySet<PersistCode>, post: PostResult): boolean {
  return degradingCodes([...codes]).every((code) => code === "FAILED_POST" && post.push_status === "NO_DIGEST");
}

// An unparseable history restarts the trend rather than hold the board hostage; other read failures are the step's.
async function writeDashboard(
  store: StateStore,
  log: ObsLog,
  d: DashboardWrite,
  list: (o: ListedObject) => void,
): Promise<void> {
  const history = await store.getDashboardHistoryForMerge();
  const reason = history.reason ?? (history.value?.incomplete ? "invalid fields" : undefined);
  if (reason) log.warn("persist.history.unreadable", { code: "STATE_OBJECT_INVALID", reason });
  // The run page first: a failure after it leaves a harmless orphan page, never a dead run link.
  if (d.input !== undefined) {
    const written = await store.putDashboardInput(d.input.run.run_id, d.input);
    if (d.seal_input === true) list(written);
  }
  await store.putBytes(d.run_key, d.run, HTML_CONTENT_TYPE);
  await store.putDashboardHistory(appendHistory(history.value?.history ?? null, d.summary, d.set_aside), history.etag);
  await store.putDashboardIndex(d.index);
}

export async function persistRun(deps: PersistDeps, plan: PersistPlan): Promise<PersistOutcome> {
  const log = deps.log ?? rootLog.child({ module: "persist" });
  const clock = deps.clock ?? (() => new Date());
  const steps = Object.fromEntries(PERSIST_ORDER.map((s) => [s, "SKIPPED"])) as Record<PersistStep, PersistStepStatus>;
  const order: PersistStep[] = [];
  const codes = new Set<PersistCode>();
  // Written, idempotent and refused alike.
  const listed = new Map<string, RunObjectEntry>();
  // For the telemetry's footprint.
  const footprint = { objects: 0, bytes: 0 };
  const sealedInputs: ListedObject[] = [];
  for (const o of plan.early_objects ?? []) {
    listed.set(o.key, { key: o.key, sha256: o.sha256, bytes: o.bytes });
    if (o.refused === true) continue;
    footprint.objects += 1;
    footprint.bytes += o.bytes;
  }

  // IDEMPOTENT when every write-once object was already there with the same bytes.
  const attempt = async (
    step: PersistStep,
    code: PersistCode,
    fn: (sink: WriteOnceSink) => Promise<void>,
  ): Promise<boolean> => {
    order.push(step);
    const outcomes: WriteOnceOutcome[] = [];
    const sink: WriteOnceSink = (object, outcome) => {
      outcomes.push(outcome);
      listed.set(object.key, {
        key: object.key,
        sha256: object.sha256,
        bytes: object.bytes,
      });
      if (outcome !== "refused") {
        footprint.objects += 1;
        footprint.bytes += object.bytes;
      }
    };
    try {
      await fn(sink);
      steps[step] = outcomes.length > 0 && outcomes.every((o) => o === "idempotent") ? "IDEMPOTENT" : "DONE";
      return true;
    } catch (e) {
      steps[step] = "FAILED";
      const refused = isStateError(e, "STATE_OVERWRITE_REFUSED");
      codes.add(refused ? "STATE_OVERWRITE_REFUSED" : code);
      log.error("persist.step.failed", {
        code: wardenCode(e),
        error: errorInfo(e),
        step,
        run_id: logId("run_id", plan.manifest.run_id),
      });
      return false;
    }
  };

  const checkPreCommitAbort = (): void => {
    deps.signal?.throwIfAborted();
  };

  // (a) + (b): every pre-manifest write checks for cancellation before starting; none blocks the post once started.
  checkPreCommitAbort();
  await attempt("snapshot", "STATE_WRITE_FAILED", async (sink) => {
    await deps.store.putSnapshot(plan.snapshot, sink);
    if (plan.ember_scan !== undefined)
      await deps.store.putJsonOnce(
        EmberScan,
        stateKeys.emberScan(deps.store.scope, plan.manifest.run_id),
        plan.ember_scan,
        sink,
      );
  });
  checkPreCommitAbort();
  await attempt("findings", "STATE_WRITE_FAILED", (sink) => deps.store.putFindings(plan.board, sink));
  // Bound by S3 version. Only the full profile writes the behaviour baseline; a log run reads its pinned version.
  const trusted: TrustedState = { ...(plan.trusted_prior ?? {}) };
  const bind = (name: TrustedKey, put: VersionedPut): void => {
    if (put.version_id === null) {
      log.error("state.trusted.unversioned", {
        step: name,
        run_id: logId("run_id", plan.manifest.run_id),
      });
      return;
    }
    trusted[name] = {
      key: put.key,
      version_id: put.version_id,
      sha256: put.sha256,
    };
  };
  if (scopeProfile(deps.store.scope) === "full") {
    checkPreCommitAbort();
    await attempt("aggregates", "STATE_WRITE_FAILED", async (sink) => {
      bind("aggregates", await deps.store.putAggregates(plan.aggregates));
      if (plan.scoped_history && Object.keys(plan.scoped_history).length)
        await deps.store.putGzJsonOnce(
          ScopedHistory,
          stateKeys.scopedHistory(deps.store.scope, plan.manifest.run_id),
          plan.scoped_history,
          sink,
        );
    });
  }
  checkPreCommitAbort();
  await attempt("resolved_index", "STATE_WRITE_FAILED", async (sink) => {
    bind("resolved_index", await deps.store.putResolvedIndex(plan.resolved_index));
    if (plan.revocations)
      await deps.store.putGzJsonOnce(
        RevocationHistory,
        stateKeys.revocations(deps.store.scope, plan.manifest.run_id),
        plan.revocations,
        sink,
      );
  });
  const memory = plan.agent_memory;
  if (memory !== undefined) {
    checkPreCommitAbort();
    await attempt("agent_memory", "AGENT_MEMORY_WRITE_FAILED", async (sink) => {
      if (memory.run_id !== plan.manifest.run_id) {
        throw new StateError("STATE_OBJECT_INVALID", "the agent memory names another run");
      }
      await writeAgentMemory(deps.store, memory, sink);
    });
  }
  checkPreCommitAbort();
  await attempt("evidence", "STATE_WRITE_FAILED", (sink) =>
    deps.store.putEvidence(plan.manifest.run_id, plan.evidence, undefined, sink),
  );
  // (a''): each refuses a record naming another run or profile, so a stale one is never sealed under this run.
  let countersReport: PersistOutcome["counters"] = null;
  let telemetryReport: PersistOutcome["telemetry"] = null;
  const obsPlan = plan.obs;
  if (obsPlan !== undefined) {
    const record = obsPlan.telemetry;
    const own = record.run_id === plan.manifest.run_id && record.profile === scopeProfile(deps.store.scope);
    checkPreCommitAbort();
    await attempt("counters", "COUNTERS_WRITE_FAILED", async (sink) => {
      if (!own) throw new StateError("STATE_OBJECT_INVALID", "the telemetry record names another run or profile");
      // Under the instance prefix, one directory per profile.
      const out = await writeCounters(
        deps.store.withProfile("full"),
        deps.store.scope,
        {
          telemetry: record,
          state: plan.manifest.state,
          died_won: obsPlan.died_won,
        },
        sink,
      );
      countersReport = {
        prev_run_id: out.prev_run_id,
        skipped: out.skipped,
        broken: out.broken,
      };
      if (out.code !== null) {
        codes.add(out.code);
        log.warn("telemetry.written", {
          step: "counters",
          code: out.code,
          broken: out.broken,
          skipped: out.skipped,
          bytes: out.bytes,
          run_id: logId("run_id", plan.manifest.run_id),
        });
      } else {
        log.info("telemetry.written", {
          step: "counters",
          bytes: out.bytes,
          run_id: logId("run_id", plan.manifest.run_id),
        });
      }
    });
    checkPreCommitAbort();
    await attempt("telemetry", "TELEMETRY_WRITE_FAILED", async (sink) => {
      if (!own) throw new StateError("STATE_OBJECT_INVALID", "the telemetry record names another run or profile");
      const sealed: RunTelemetry = {
        ...record,
        footprint: {
          ...record.footprint,
          objects_written: footprint.objects,
          bytes_written: footprint.bytes,
        },
      };
      const encoded = encodeTelemetry(sealed);
      if (!encoded.ok) {
        log.warn("telemetry.unwritten", {
          step: "telemetry",
          reason: encoded.reason,
          ...(encoded.reason === "invalid"
            ? { issues: encoded.issues, first_issues: encoded.first.map((issue) => logId("schema_issue", issue)) }
            : { bytes: encoded.bytes }),
          run_id: logId("run_id", plan.manifest.run_id),
        });
        throw new StateError("STATE_OBJECT_INVALID", `telemetry refused: ${encoded.reason}`);
      }
      const body = new Uint8Array(encoded.body);
      await deps.store.putBytesOnce(
        stateKeys.telemetry(deps.store.scope, record.run_id),
        body,
        "application/gzip",
        sink,
      );
      telemetryReport = { bytes: body.byteLength, sha256: createHash("sha256").update(body).digest("hex") };
      log.info("telemetry.written", {
        step: "telemetry",
        bytes: body.byteLength,
        trimmed: encoded.trimmed,
        run_id: logId("run_id", plan.manifest.run_id),
      });
    });
  }

  // Commit boundary: abort before writing the manifest; once putManifest begins, let manifest/post/ledger settle.
  checkPreCommitAbort();
  const manifest: SnapshotManifest = {
    ...plan.manifest,
    trusted_state: trusted,
  };
  const dashboard = plan.dashboard;
  let post!: PostResult;
  let posted_at!: IsoDateTime;
  let record!: PostRecord;
  let postWritten = false;
  let objects!: RunObjectEntry[];
  let objectsList!: Uint8Array;
  let ledgerRecord: RunLedgerRecord | null = null;
  let ledgerResult: LedgerWriteResult | null = null;
  deps.onCommitStart?.();
  try {
    await attempt("manifest", "STATE_WRITE_FAILED", (sink) => deps.store.putManifest(manifest, sink));

    // (b'): before the post so the footer's board link resolves; its failure blocks nothing.
    if (dashboard !== undefined) {
      order.push("dashboard");
      try {
        await writeDashboard(deps.store, log, dashboard, (o) => sealedInputs.push(o));
        steps.dashboard = "DONE";
      } catch (e) {
        steps.dashboard = "FAILED";
        codes.add(DASHBOARD_WRITE_FAILED);
        log.warn("persist.dashboard.failed", {
          error: errorInfo(e),
          step: "dashboard",
          run_id: logId("run_id", plan.manifest.run_id),
        });
      }
    }

    // (c)
    order.push("post");
    try {
      post = await plan.post();
      // NOT_PUSHED: no push destination configured, so SKIPPED, not a failure.
      steps.post = post.push_status === 200 ? "DONE" : post.push_status === NOT_PUSHED ? "SKIPPED" : "FAILED";
    } catch (e) {
      log.error("persist.post.failed", {
        error: errorInfo(e),
        run_id: logId("run_id", plan.manifest.run_id),
      });
      post = { push_status: "POST_EXCEPTION", attempts: 1, payloads: 0 };
      steps.post = "FAILED";
    }
    if (post.push_status !== 200 && post.push_status !== NOT_PUSHED) codes.add("FAILED_POST");
    posted_at = clock().toISOString();

    // (d): whatever the status, so the successor tells "unconfirmed" from "confirmed failed".
    record = {
      run_id: plan.manifest.run_id,
      instance_id: plan.manifest.instance_id,
      posted_at,
      push_status: post.push_status,
      digest_sha256: plan.digest_sha256,
      attempts: Math.max(1, post.attempts),
      payloads: Math.max(0, post.payloads),
      ...(post.push === undefined ? {} : { push: post.push }),
      ...(post.notice_published === undefined ? {} : { notice_published: post.notice_published }),
      ...(post.notice_held === undefined ? {} : { notice_held: post.notice_held }),
      ...(post.notice_subscriptions === undefined ? {} : { notice_subscriptions: post.notice_subscriptions }),
      ...(post.full_baseline === undefined ? {} : { full_baseline: post.full_baseline }),
    };
    postWritten = await attempt("post_record", "STATE_WRITE_FAILED", (sink) => deps.store.putPost(record, sink));

    // Listed only now, when every write that could have failed before the seal has been tried.
    // The run's write record also holds a failure whose writer caught it and went on, and a write still in flight.
    if (
      sealedInputs.length > 0 &&
      onlyReportMissing(codes, post) &&
      !plan.early_objects?.some((o) => o.refused === true) &&
      (await deps.store.runWrites.allLanded(deps.signal))
    )
      for (const o of sealedInputs) listed.set(o.key, o);

    // (d'): last write-once object; sealed whether or not the put lands; missing or differing is RUN_OBJECT_REWRITTEN.
    objects = [
      ...listed.values(),
      ...(plan.spool_objects ?? []).map((o) => ({
        key: o.key,
        sha256: o.sha256,
        bytes: o.bytes,
        bucket: "spool" as const,
      })),
    ].sort(byKeyThenBucket);
    objectsList = objectsListBytes(objects);
    await attempt("objects", "STATE_WRITE_FAILED", (sink) =>
      deps.store.putObjectsList(plan.manifest.run_id, objectsList, sink),
    );

    // (e)
    order.push("ledger");
    try {
      const landed = (step: PersistStep): boolean => steps[step] === "DONE" || steps[step] === "IDEMPOTENT";
      ledgerRecord = plan.ledgerRecord(post, posted_at, objectsList, {
        counters: landed("counters"),
        telemetry: landed("telemetry"),
        telemetry_sha256: landed("telemetry")
          ? ((telemetryReport as PersistOutcome["telemetry"])?.sha256 ?? null)
          : null,
      });
      ledgerResult = await deps.ledger.writeRecord(ledgerRecord);
      if (ledgerResult.status === "MISMATCH") {
        steps.ledger = "FAILED";
        codes.add("LEDGER_MISMATCH");
      } else steps.ledger = ledgerResult.status === "WRITTEN" ? "DONE" : "IDEMPOTENT";
    } catch (e) {
      steps.ledger = "FAILED";
      codes.add(isStateError(e, "LEDGER_MISMATCH") ? "LEDGER_MISMATCH" : "LEDGER_WRITE_FAILED");
      log.error("persist.ledger.failed", {
        code: wardenCode(e),
        error: errorInfo(e),
        run_id: logId("run_id", plan.manifest.run_id),
      });
    }
    if (
      (steps.manifest === "DONE" || steps.manifest === "IDEMPOTENT") &&
      (steps.ledger === "DONE" || steps.ledger === "IDEMPOTENT") &&
      ledgerRecord !== null
    ) {
      deps.onCommitted?.({ manifest, ledger: ledgerRecord });
    }
  } finally {
    deps.onCommitEnd?.();
  }

  // Publish the optional projection only for a complete board write accepted by the ledger. An idempotent ledger
  // retry cannot attach a different projection to an earlier writer's record.
  if (
    !deps.signal?.aborted &&
    steps.dashboard === "DONE" &&
    steps.ledger === "DONE" &&
    dashboard?.input !== undefined &&
    dashboard.input.run.run_id === ledgerRecord?.run_id &&
    dashboard.input.run.instance_id === ledgerRecord.instance_id &&
    dashboard.input.run.started === ledgerRecord.started &&
    ledgerRecord.profile === "full"
  ) {
    const generation = ledgerRecord.authority?.generation ?? 1;
    if (
      dashboard.proposals &&
      dashboard.proposalGeneration === generation &&
      ledgerRecord.state === "COMPLETE" &&
      dashboard.input.run.state === "COMPLETE"
    ) {
      try {
        await putDashboardProposals(deps.store, dashboard.input, generation, dashboard.proposals);
      } catch (e) {
        log.warn("persist.dashboard.account_reads_failed", { projection: "proposals", error: errorInfo(e) });
      }
    }
    if (
      dashboard.account_reads !== undefined &&
      (ledgerRecord.state !== "FAILED" || dashboard.input.run.state === "FAILED") &&
      (ledgerRecord.authority === undefined || dashboard.account_reads.generation === generation)
    ) {
      try {
        await deps.store.putDashboardAccountReads(dashboard.input, dashboard.account_reads);
      } catch (e) {
        log.warn("persist.dashboard.account_reads_failed", { error: errorInfo(e) });
      }
    }
    if (
      dashboard.read_management?.generation === generation &&
      ledgerRecord.state !== "FAILED" &&
      dashboard.input.run.state !== "FAILED"
    ) {
      try {
        await deps.store.putDashboardReadManagement(dashboard.input, dashboard.read_management);
      } catch (e) {
        log.warn("persist.dashboard.account_reads_failed", { projection: "read_management", error: errorInfo(e) });
      }
    }
  }

  // (f): only behind a CWL record with these hashes; otherwise the next run's readHeads repairs or reports.
  if (steps.ledger === "DONE" || steps.ledger === "IDEMPOTENT") {
    const rec = ledgerRecord;
    if (rec !== null) {
      const ok = await attempt("head", "STATE_WRITE_FAILED", () => deps.ledger.writeHead(rec));
      if (!ok) codes.add("LEDGER_HEAD_STALE");
    }
  }

  // (g): a run whose record did not land leaves a marker the console lists; its failure changes nothing.
  if (steps.ledger === "FAILED") {
    try {
      await deps.store.putUnrecorded({
        v: 1,
        run_id: plan.manifest.run_id,
        instance_id: plan.manifest.instance_id,
        profile: scopeProfile(deps.store.scope),
        state:
          plan.manifest.state === "COMPLETE" || plan.manifest.state === "PARTIAL" ? "DEGRADED" : plan.manifest.state,
        at: clock().toISOString(),
        failed: order.filter((step) => steps[step] === "FAILED"),
        codes: [...codes],
      });
    } catch (e) {
      log.warn("persist.step.failed", {
        code: wardenCode(e),
        error: errorInfo(e),
        step: "persist_post",
        run_id: logId("run_id", plan.manifest.run_id),
      });
    }
  }

  const outcome: PersistOutcome = {
    steps,
    order,
    codes: [...codes],
    post,
    post_record: postWritten ? record : null,
    ledger: ledgerResult,
    ledger_record: ledgerRecord,
    objects,
    objects_list: objectsList,
    counters: countersReport,
    telemetry: telemetryReport,
    degraded: degradingCodes([...codes]).length > 0,
    // NOT_PUSHED (204): no push destination, a supported configuration.
    post_failed: post.push_status !== 200 && post.push_status !== NOT_PUSHED,
  };
  log.info("persist.finished", {
    run_id: logId("run_id", plan.manifest.run_id),
    steps,
    codes: outcome.codes,
  });
  return outcome;
}

function byKeyThenBucket(a: RunObjectEntry, b: RunObjectEntry): number {
  if (a.key !== b.key) return a.key < b.key ? -1 : 1;
  const x = a.bucket ?? "state";
  const y = b.bucket ?? "state";
  return x === y ? 0 : x < y ? -1 : 1;
}

// ---- The next run's check of the run before it ----

// Each is RUN_OBJECT_REWRITTEN. list_invalid: hashes right yet does not parse; checksum: wrong or no stored SHA-256.
export const RUN_OBJECT_PROBLEMS = [
  "list_missing",
  "list_differs",
  "list_invalid",
  "object_missing",
  "checksum",
  "size",
] as const;
export type RunObjectProblem = (typeof RUN_OBJECT_PROBLEMS)[number];

// The rest are counted unread.
export const RUN_OBJECTS_CHECK_MAX = 500;

export interface RunObjectsCheck {
  run_id: RunLedgerRecord["run_id"];
  // 0 when the list could not be used.
  listed: number;
  checked: number;
  // Past the cap or HEAD did not answer. Never a finding on its own.
  unread: number;
  // Another bucket, expired by its lifecycle; not read here.
  spool: number;
  problems: Partial<Record<RunObjectProblem, number>>;
}

// What every record sealed before any run object was written carries.
const EMPTY_LIST_SHA256 = createHash("sha256").update("[]").digest("hex");

// HEAD-checks a sealed record's objects (SHA-256, size) without reading them; null without a seal. The list is
// hashed against the seal first, so every key checked is one the run wrote.
export async function checkRunObjects(
  store: StateStore,
  record: RunLedgerRecord,
  options: { max?: number; concurrency?: number } = {},
): Promise<RunObjectsCheck | null> {
  const rc = record.rc;
  if (rc === undefined) return null;
  const out: RunObjectsCheck = {
    run_id: record.run_id,
    listed: 0,
    checked: 0,
    unread: 0,
    spool: 0,
    problems: {},
  };
  const found = (problem: RunObjectProblem, n = 1): void => {
    out.problems[problem] = (out.problems[problem] ?? 0) + n;
  };

  let bytes: Uint8Array | null;
  try {
    bytes = await store.getBytes(stateKeys.objects(store.scope, record.run_id), OBJECTS_LIST_MAX_BYTES);
  } catch (e) {
    if (!isStateError(e, "STATE_OBJECT_INVALID")) throw e;
    found("list_differs");
    return out;
  }
  if (bytes === null) {
    // A record sealed over the empty list names no object.
    if (rc.objects_sha256 !== EMPTY_LIST_SHA256) found("list_missing");
    return out;
  }
  if (createHash("sha256").update(bytes).digest("hex") !== rc.objects_sha256) {
    found("list_differs");
    return out;
  }
  let list: RunObjectsList;
  try {
    list = RunObjectsList.parse(parseUnknown(Buffer.from(bytes).toString("utf8")));
  } catch {
    found("list_invalid");
    return out;
  }
  out.listed = list.length;
  const state = list.filter((e) => e.bucket === "state");
  out.spool = list.length - state.length;
  const max = Math.max(0, options.max ?? RUN_OBJECTS_CHECK_MAX);
  const queue = state.slice(0, max);
  out.unread = state.length - queue.length;
  // Through the instance's store: run objects sit under the profile prefix, counters under obs/.
  const root = store.withProfile("full");
  const worker = async (): Promise<void> => {
    for (let entry = queue.shift(); entry !== undefined; entry = queue.shift()) {
      let stored: Awaited<ReturnType<StateStore["headChecksum"]>>;
      try {
        stored = await root.headChecksum(entry.key);
      } catch {
        out.unread += 1;
        continue;
      }
      out.checked += 1;
      if (stored === null) found("object_missing");
      else if (stored.sha256 !== entry.sha256) found("checksum");
      else if (stored.bytes !== entry.bytes) found("size");
    }
  };
  const width = Math.max(1, Math.min(options.concurrency ?? 8, queue.length));
  await Promise.all(Array.from({ length: width }, worker));
  return out;
}

// ---- The agents' memory ----
// agent/memory/<yyyy-mm>/<run_id>.json, write-once and listed so the record seals it. Read only from chained records
// the caller hands in (never a listing) at the sealed hash; anything rewritten or put beside it is refused and counted.

/** A refused overwrite propagates as STATE_OVERWRITE_REFUSED. */
export async function writeAgentMemory(
  store: StateStore,
  m: AgentMemory,
  sink?: WriteOnceSink,
): Promise<{ key: string; sha256: string; bytes: number }> {
  const key = stateKeys.agentMemory(store.scope, m.run_id);
  const bytes = encodeAgentMemory(m);
  if (bytes.byteLength > MEMORY_LIMITS.bytes_max) {
    throw new StateError("STATE_OBJECT_INVALID", "agent memory exceeds its byte cap", { key });
  }
  await store.putBytesOnce(key, bytes, "application/json", sink);
  return { key, sha256: createHash("sha256").update(bytes).digest("hex"), bytes: bytes.byteLength };
}

export interface MemoryRead {
  // Newest first, at sealed bytes; last 30 days, at most MEMORY_LIMITS.read_max.
  memories: AgentMemory[];
  // Accused lineage keys within 400 days, from the newest memory.
  accused: AccusedKey[];
  // Code-only case ids within 400 days: a union, so one memory that lost the carry loses nothing.
  code_only: CodeOnlyMark[];
  read: number;
  // Past the cap, not read (never silent).
  unread: number;
  // Rewritten after the seal, list mismatch, unparseable, another run's, or a failed read.
  refused: number;
}

type MemoryOne = { kind: "none" } | { kind: "refused" } | { kind: "read"; memory: AgentMemory };

async function readMemoryOf(store: StateStore, record: RunLedgerRecord): Promise<MemoryOne> {
  if (record.rc === undefined) return { kind: "none" };
  const runId = record.run_id;
  try {
    const listBytes = await store.getBytes(stateKeys.objects(store.scope, runId), OBJECTS_LIST_MAX_BYTES);
    if (listBytes === null) return { kind: "none" };
    if (sha256Bytes(listBytes) !== record.rc.objects_sha256) return { kind: "refused" };
    const list = RunObjectsList.safeParse(parseUnknown(Buffer.from(listBytes).toString("utf8")));
    if (!list.success) return { kind: "refused" };
    const key = stateKeys.agentMemory(store.scope, runId);
    const entry = list.data.find((e) => e.bucket === "state" && e.key === key);
    if (entry === undefined) return { kind: "none" };
    const bytes = await store.getBytes(key, MEMORY_LIMITS.bytes_max);
    if (bytes === null || sha256Bytes(bytes) !== entry.sha256) return { kind: "refused" };
    const m = AgentMemory.safeParse(parseUnknown(Buffer.from(bytes).toString("utf8")));
    if (!m.success || m.data.run_id !== runId) return { kind: "refused" };
    return { kind: "read", memory: m.data };
  } catch {
    // A failed read settles nothing: that memory is simply absent.
    return { kind: "refused" };
  }
}

function sha256Bytes(b: Uint8Array): string {
  return createHash("sha256").update(b).digest("hex");
}

/** Memories of the last 30 days up to the cap, newest first; with none, the newest within 400 days for accused keys. */
export async function readAgentMemory(
  store: StateStore,
  records: readonly RunLedgerRecord[],
  now: Date,
): Promise<MemoryRead> {
  const DAY = 86_400_000;
  const nowMs = now.getTime();
  const byNewest = (a: RunLedgerRecord, b: RunLedgerRecord): number =>
    a.finished < b.finished ? 1 : a.finished > b.finished ? -1 : a.run_id < b.run_id ? 1 : -1;
  const memories: AgentMemory[] = [];
  let refused = 0;
  let unread = 0;
  let newest: AgentMemory | null = null;
  for (const r of [...records].sort(byNewest)) {
    const age = nowMs - Date.parse(r.finished);
    if (!(age >= 0)) continue;
    const recent = age <= MEMORY_LIMITS.read_days * DAY;
    if (!recent && (newest !== null || age > MEMORY_LIMITS.accused_days * DAY)) break;
    if (recent && memories.length >= MEMORY_LIMITS.read_max) {
      unread++;
      continue;
    }
    const one = await readMemoryOf(store, r);
    if (one.kind === "refused") refused++;
    if (one.kind !== "read") continue;
    if (newest === null) newest = one.memory;
    if (recent) memories.push(one.memory);
  }
  const today = now.toISOString().slice(0, 10);
  const accused = newest === null ? [] : carryAccused(newest.accused, [], today);
  const carried = [...(newest === null ? [] : [newest]), ...memories].flatMap((m) => m.code_only ?? []);
  const code_only = carryCodeOnly(carried, [], today);
  return { memories, accused, code_only, read: memories.length, unread, refused };
}

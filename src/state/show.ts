import type { EventRecord } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { Finding } from "../model/finding.js";
import type { SnapshotManifest } from "../model/manifest.js";
import type { Eid, FindingId, Gid, RunId, Sha256Hex, SuppressionId, Tid } from "../model/primitives.js";
import type { CitedRecords } from "../policy/bind.js";
import type { FindingsBoard, PostRecord, RunListing, StateStore } from "./s3.js";

// The analyst-side bundle reader behind `warden show` and `warden suppress` (S3 layout): walks runs/ newest →
// oldest through the StateStore and never writes. Boards are report_hash-checked on read (s3.ts), so an edited board
// surfaces as STATE_OBJECT_INVALID, never as an answer.

export const DEFAULT_MAX_RUNS = 30;
export const DEFAULT_MAX_SNAPSHOTS = 3;

export interface RunView {
  run_id: RunId;
  latest: boolean;
  manifest: SnapshotManifest | null;
  post: PostRecord | null;
  board: FindingsBoard | null;
}

export interface FindingView {
  run_id: RunId;
  scan?: Pick<SnapshotManifest, "run_id" | "started" | "finished">;
  latest: boolean;
  finding: Finding;
  // evidence/<run_id>/<eid>.json for each cited record that was persisted; event citations live in the snapshot.
  cited: EvidenceRecord[];
  missing: Eid[];
}

export interface EvidenceView {
  run_id: RunId;
  latest: boolean;
  record: EvidenceRecord;
  source: "evidence" | "snapshot";
}

export interface EventView {
  run_id: RunId;
  latest: boolean;
  record: EventRecord;
}

export interface GroupView {
  run_id: RunId;
  gid: Gid;
  findings: Finding[];
}

export interface SuppressionView {
  run_id: RunId | null;
  // Findings the latest board holds SUPPRESSED under this id; empty = orphan (a V-025 line).
  suppressed: Finding[];
  // Findings on the latest board with the suppression's fingerprint, whatever their state.
  matching: Finding[];
}

export interface BundleReaderOptions {
  max_runs?: number;
  max_snapshots?: number;
}

export class BundleReader {
  readonly store: StateStore;
  private readonly maxRuns: number;
  private readonly maxSnapshots: number;
  private listing: RunListing[] | null = null;
  private readonly boards = new Map<RunId, FindingsBoard | null>();

  constructor(store: StateStore, options: BundleReaderOptions = {}) {
    this.store = store;
    this.maxRuns = options.max_runs ?? DEFAULT_MAX_RUNS;
    this.maxSnapshots = options.max_snapshots ?? DEFAULT_MAX_SNAPSHOTS;
  }

  // runs/ newest first, listed once per reader.
  async runs(): Promise<RunListing[]> {
    if (this.listing === null) this.listing = await this.store.listRuns();
    return this.listing;
  }

  // The newest run that left a manifest: what "the latest bundle" means everywhere below.
  async latestRunId(): Promise<RunId | null> {
    const runs = await this.runs();
    return runs.find((r) => r.manifest)?.run_id ?? null;
  }

  private async withManifest(): Promise<RunId[]> {
    const runs = await this.runs();
    return runs
      .filter((r) => r.manifest)
      .slice(0, this.maxRuns)
      .map((r) => r.run_id);
  }

  async board(runId: RunId): Promise<FindingsBoard | null> {
    const cached = this.boards.get(runId);
    if (cached !== undefined) return cached;
    const board = await this.store.getFindings(runId);
    this.boards.set(runId, board);
    return board;
  }

  async run(runId: RunId): Promise<RunView | null> {
    const runs = await this.runs();
    const entry = runs.find((r) => r.run_id === runId);
    if (entry === undefined) return null;
    const latest = (await this.latestRunId()) === runId;
    const manifest = entry.manifest ? await this.store.getManifest(runId) : null;
    const post = entry.post ? await this.store.getPost(runId) : null;
    const board = entry.manifest ? await this.board(runId) : null;
    return { run_id: runId, latest, manifest, post, board };
  }

  // Newest board that carries the finding; the cited records from that run's evidence/ prefix.
  async finding(id: FindingId): Promise<FindingView | null> {
    const latest = await this.latestRunId();
    for (const runId of await this.withManifest()) {
      const board = await this.board(runId);
      const finding = board?.findings.find((f) => f.finding_id === id);
      if (finding === undefined) continue;
      const cited = await this.citedRecords(runId, finding);
      const scan = await this.store.getManifest(runId).catch(() => null);
      return {
        run_id: runId,
        latest: runId === latest,
        finding,
        cited: cited.records,
        missing: cited.missing,
        ...(scan === null ? {} : { scan }),
      };
    }
    return null;
  }

  async originalEvidence(view: FindingView, refs: readonly string[]) {
    const at = Date.parse(view.finding.last_seen);
    for (const runId of await this.withManifest()) {
      if (runId === view.run_id) continue;
      const scan = await this.store.getManifest(runId).catch(() => null);
      if (scan === null || !(Date.parse(scan.started) <= at && at <= Date.parse(scan.finished))) continue;
      const board = await this.board(runId).catch(() => null);
      if (
        board?.findings.some((f) => f.finding_id === view.finding.finding_id && Date.parse(f.last_seen) === at) !== true
      )
        continue;
      const read = await Promise.all(refs.map((ref) => this.store.getEvidence(runId, ref as Eid).catch(() => null)));
      return { scan, records: read.filter((row): row is EvidenceRecord => row !== null) };
    }
    return undefined;
  }

  // Cited copy first (evidence/<run_id>/<eid>.json), then the latest snapshot for an uncited record.
  async evidence(eid: Eid): Promise<EvidenceView | null> {
    const latest = await this.latestRunId();
    for (const runId of await this.withManifest()) {
      const record = await this.store.getEvidence(runId, eid);
      if (record !== null) return { run_id: runId, latest: runId === latest, record, source: "evidence" };
    }
    if (latest === null) return null;
    const snapshot = await this.store.getSnapshot(latest);
    const record = snapshot?.evidence.find((e) => e.eid === eid);
    return record === undefined ? null : { run_id: latest, latest: true, record, source: "snapshot" };
  }

  // Events are persisted in the snapshots only; the window is 25 h, so a few runs back suffice.
  async event(tid: Tid): Promise<EventView | null> {
    const latest = await this.latestRunId();
    for (const runId of (await this.withManifest()).slice(0, this.maxSnapshots)) {
      const snapshot = await this.store.getSnapshot(runId);
      const record = snapshot?.events.find((t) => t.tid === tid);
      if (record !== undefined) return { run_id: runId, latest: runId === latest, record };
    }
    return null;
  }

  // Groups are not persisted as objects; the latest board's findings carry group_id.
  async group(gid: Gid): Promise<GroupView | null> {
    const latest = await this.latestRunId();
    if (latest === null) return null;
    const board = await this.board(latest);
    const findings = board?.findings.filter((f) => f.group_id === gid) ?? [];
    return findings.length === 0 ? null : { run_id: latest, gid, findings };
  }

  async suppression(id: SuppressionId, fingerprint: Sha256Hex): Promise<SuppressionView> {
    const latest = await this.latestRunId();
    if (latest === null) return { run_id: null, suppressed: [], matching: [] };
    const findings = (await this.board(latest))?.findings ?? [];
    return {
      run_id: latest,
      suppressed: findings.filter((f) => f.suppression?.id === id),
      matching: findings.filter((f) => f.fingerprint === fingerprint),
    };
  }

  // The records a suppression binds to (I8): the run's persisted copies of the finding's e/ citations. A missing
  // copy falls back to the citation's ahash_at_eval inside materialAhashOf, so the caller can say which did.
  async citedRecords(
    runId: RunId,
    finding: Pick<Finding, "evidence">,
  ): Promise<{ records: EvidenceRecord[]; missing: Eid[]; cited: CitedRecords }> {
    const byEid = new Map<Eid, EvidenceRecord>();
    const missing: Eid[] = [];
    for (const c of finding.evidence) {
      if (!c.ref.startsWith("e/")) continue;
      const eid = c.ref as Eid;
      if (byEid.has(eid)) continue;
      const record = await this.store.getEvidence(runId, eid);
      if (record === null) missing.push(eid);
      else byEid.set(eid, record);
    }
    return { records: [...byEid.values()], missing, cited: { byEid: (eid) => byEid.get(eid) } };
  }
}

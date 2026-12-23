import { createHash } from "node:crypto";
import { parseUnknown } from "../json/parse.js";
import type { EvidenceKind, EvidenceRecord } from "../model/evidence.js";
import { type RunLedgerRecord, type RunObjectEntry, RunObjectsList } from "../model/ledger.js";
import { type Coverage, manifestWithReadObservations, SnapshotManifest, stateKeys } from "../model/manifest.js";
import type { RunId } from "../model/primitives.js";
import { ReceiptObservations } from "../model/receipt.js";
import { OBJECTS_LIST_MAX_BYTES, type StateStore, unreadManifestObservations } from "./s3.js";

// The state an hourly check reads (snapshot needs): the snapshot of the newest chained full
// run, at the bytes that run sealed. The ledger record (CloudWatch Logs, the newest of the full profile's chain, never
// a bucket listing) seals the SHA-256 of the run's objects list; the list names the SHA-256 of the run's manifest and
// snapshot. Each is read and checked against that before it is parsed, so a snapshot or manifest written over or put
// beside the run's own is never what an hourly check judges. The age is the record's own `finished`.
//   read: both objects are the sealed bytes and parse.
//   none: no chained full run, a record with no seal, or a run that wrote no snapshot or manifest.
//   unreadable: a listed object is gone, differs from the seal, does not parse, or could not be read.
export type HeldReadStatus = "read" | "none" | "unreadable";

export interface HeldRead {
  status: HeldReadStatus;
  run_id: RunId | null;
  // Hours from the record's `finished` to `now`, fractional, never negative; null when nothing was read.
  age_hours: number | null;
  // Only the kinds asked for.
  evidence: EvidenceRecord[];
  receipts: Coverage["receipts"];
  observations_unread?: string;
  regions_by_account: Coverage["regions_by_account"];
  clusters: Coverage["clusters"];
}

const HOUR_MS = 3_600_000;

function empty(status: Exclude<HeldReadStatus, "read">, run_id: RunId | null): HeldRead {
  return { status, run_id, age_hours: null, evidence: [], receipts: [], regions_by_account: {}, clusters: [] };
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

// `store` is the full profile's store. `kinds` are the snapshot needs of the checks this run evaluates; with none the
// snapshot is not read at all.
export async function readHeldState(
  store: StateStore,
  record: RunLedgerRecord | null,
  now: Date,
  kinds: ReadonlySet<EvidenceKind>,
  signal?: AbortSignal,
): Promise<HeldRead> {
  if (record === null || record.rc === undefined) return empty("none", record?.run_id ?? null);
  const run_id = record.run_id;
  try {
    const listBytes = await store.getBytes(stateKeys.objects(store.scope, run_id), OBJECTS_LIST_MAX_BYTES, signal);
    if (listBytes === null) return empty("none", run_id);
    if (sha256Hex(listBytes) !== record.rc.objects_sha256) return empty("unreadable", run_id);
    const parsed = RunObjectsList.safeParse(parseUnknown(Buffer.from(listBytes).toString("utf8")));
    if (!parsed.success) return empty("unreadable", run_id);
    const listed = (key: string): RunObjectEntry | undefined =>
      parsed.data.find((e) => e.bucket === "state" && e.key === key);
    const manifestEntry = listed(stateKeys.manifest(store.scope, run_id));
    const snapshotEntry = listed(stateKeys.snapshot(store.scope, run_id));
    if (manifestEntry === undefined || snapshotEntry === undefined) return empty("none", run_id);

    const manifestBytes = await store.getBytes(stateKeys.manifest(store.scope, run_id), undefined, signal);
    if (manifestBytes === null || sha256Hex(manifestBytes) !== manifestEntry.sha256) {
      return empty("unreadable", run_id);
    }
    const manifest = SnapshotManifest.safeParse(parseUnknown(Buffer.from(manifestBytes).toString("utf8")));
    if (!manifest.success || manifest.data.run_id !== run_id) return empty("unreadable", run_id);

    const snapshot =
      kinds.size === 0 ? null : await store.getBaselineSnapshot(run_id, { sha256: snapshotEntry.sha256 }, signal);
    if (kinds.size > 0 && snapshot === null) return empty("unreadable", run_id);

    const observationEntry = listed(stateKeys.readObservations(store.scope, run_id));
    let decoded = manifest.data;
    if (observationEntry !== undefined) {
      try {
        const bytes = await store.getBytes(observationEntry.key, undefined, signal);
        if (bytes === null || sha256Hex(bytes) !== observationEntry.sha256) {
          decoded = unreadManifestObservations(manifest.data, { name: "ObservationSealMismatch" });
        } else {
          decoded = manifestWithReadObservations(
            manifest.data,
            ReceiptObservations.parse(parseUnknown(Buffer.from(bytes).toString("utf8"))),
          );
        }
      } catch (error) {
        decoded = unreadManifestObservations(manifest.data, error);
      }
    }
    const coverage = decoded.coverage;
    const observationsUnread = "observations_unread" in decoded ? decoded.observations_unread : undefined;
    const finished = Date.parse(record.finished);
    return {
      status: "read",
      run_id,
      age_hours: Math.max(0, now.getTime() - finished) / HOUR_MS,
      evidence: (snapshot?.evidence ?? []).filter((e) => kinds.has(e.kind)),
      receipts: coverage.receipts,
      ...(typeof observationsUnread === "string" ? { observations_unread: observationsUnread } : {}),
      regions_by_account: coverage.regions_by_account,
      clusters: coverage.clusters,
    };
  } catch {
    // A read that failed (a refused or oversized object, the bucket not answering) leaves the checks that need state
    // UNOBSERVED this hour; it never stops the run.
    return empty("unreadable", run_id);
  }
}

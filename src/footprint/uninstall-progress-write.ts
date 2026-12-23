import { readStoredVersion } from "../state/stored-version.js";
import { type Progress, readProgress } from "./uninstall-progress.js";

export const PROGRESS_BYTES = 1024 * 1024;
export type ProgressCondition = { IfNoneMatch: "*" } | { IfMatch: string };

export class ProgressWriteError extends Error {
  constructor(
    readonly code:
      | "RETIRE_PROOF_CONFLICT"
      | "RETIRE_PROGRESS_REGRESSION"
      | "RETIRE_PROGRESS_UNCHECKED"
      | "RETIRE_PROGRESS_WRITE_FAILED",
    storeCode?: string,
  ) {
    super(
      code === "RETIRE_PROOF_CONFLICT"
        ? "The stored proof changed. A new scan is required."
        : code === "RETIRE_PROGRESS_REGRESSION"
          ? "The uninstall progress would go backwards."
          : code === "RETIRE_PROGRESS_UNCHECKED"
            ? "Could not check the stored uninstall progress."
            : `The progress write failed (${storeCode}).`,
    );
  }
}

export function sameRun(a: Progress, b: Progress): boolean {
  return (
    a.uninstall_id === b.uninstall_id &&
    a.install_id === b.install_id &&
    a.release === b.release &&
    a.started_at === b.started_at &&
    a.decommission === b.decommission &&
    a.steps.length === b.steps.length &&
    a.steps.every((step, i) => {
      const other = b.steps[i];
      return (
        other &&
        step.phase === other.phase &&
        step.by === other.by &&
        step.action === other.action &&
        step.target === other.target &&
        step.quarantined === other.quarantined
      );
    })
  );
}

function advances(old: Progress, next: Progress): boolean {
  return (
    sameRun(old, next) &&
    old.updated_at <= next.updated_at &&
    (old.state !== "proving" || next.state === "proving" || next.observation > 0) &&
    (old.report_mailed_at === null || old.report_mailed_at === next.report_mailed_at) &&
    (next.observation > 0 || old.observation === 0) &&
    old.steps.every(
      (step, index) =>
        (step.action === "after_uninstall_proof" && next.observation > old.observation) ||
        (step.status !== "done" && step.status !== "absent") ||
        next.steps[index]?.status === step.status,
    )
  );
}

export async function saveProgress<T>(
  next: Progress,
  store: {
    put(condition: ProgressCondition): Promise<T>;
    read(): Promise<{ body: Uint8Array; etag: string | null; versionId?: string | null }>;
    existing?(old: Progress, version: string | null): T;
    // A create only falls through after 412. A swap can also lose a concurrent S3 operation with 409.
    lost(error: unknown, creating: boolean): boolean;
  },
): Promise<T> {
  if (
    next.state === "running" &&
    next.report_mailed_at === null &&
    next.namespace === undefined &&
    next.steps.filter((step) => step.action === "after_uninstall_proof").length === 1 &&
    next.steps.every((step) => step.status === "keeper" || step.status === "pending")
  ) {
    try {
      return await store.put({ IfNoneMatch: "*" });
    } catch (error) {
      if (!store.lost(error, true)) throw error;
    }
  }
  for (let attempt = 0; attempt < 8; attempt++) {
    let old: Progress | null;
    let etag: string | null;
    try {
      const read = await readStoredVersion(
        async () => {
          const object = await store.read();
          if (
            object.etag === null ||
            !/^"[A-Za-z0-9-]{1,128}"$/.test(object.etag) ||
            object.body.length > PROGRESS_BYTES
          )
            throw new Error();
          return { ...object, etag: object.etag };
        },
        (object) => ({
          progress: readProgress(JSON.parse(Buffer.from(object.body).toString("utf8"))),
          version: object.versionId ?? null,
        }),
      );
      etag = read.etag;
      old = read.value?.progress ?? null;
      if (old && store.existing && sameRun(old, next)) return store.existing(old, read.value?.version ?? null);
    } catch {
      throw new ProgressWriteError("RETIRE_PROGRESS_UNCHECKED");
    }
    if (!old || etag === null) throw new ProgressWriteError("RETIRE_PROGRESS_UNCHECKED");
    if (store.existing) throw new ProgressWriteError("RETIRE_PROGRESS_REGRESSION");
    if (!advances(old, next)) throw new ProgressWriteError("RETIRE_PROGRESS_REGRESSION");
    if (next.observation && next.observation !== old.observation + 1)
      throw new ProgressWriteError("RETIRE_PROOF_CONFLICT");
    try {
      return await store.put({ IfMatch: etag });
    } catch (error) {
      if (!store.lost(error, false)) throw error;
      if (next.observation) throw new ProgressWriteError("RETIRE_PROOF_CONFLICT");
    }
  }
  throw new ProgressWriteError("RETIRE_PROGRESS_UNCHECKED");
}

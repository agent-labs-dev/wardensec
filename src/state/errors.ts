import { WardenError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";

// Failure classes of the state layer (4a/8b). Codes are the tokens V-025 and the ledger render.
export type StateErrorCode =
  | "STATE_LOCK_UNVERIFIED" // versioning or Object Lock COMPLIANCE not confirmed at boot (state.bucket)
  | "STATE_OBJECT_INVALID" // an object under our prefix failed its schema, or one we were about to write would
  | "STATE_KEY_FOREIGN" // a key outside wardensec/<install id>/
  | "STATE_WRITE_FAILED" // PutObject failed; the run degrades, the digest still posts
  | "LEDGER_MISMATCH" // same run_id, different report_hash (or a head the ordering cannot produce)
  | "LEDGER_WRITE_FAILED" // PutLogEvents failed; the dead-man sees no record
  | "STATE_PRECONDITION_FAILED" // a conditional PutObject lost: another writer moved the object first
  | "STATE_OVERWRITE_REFUSED" // a write-once key already holds other bytes; it was not overwritten
  | "AGGREGATES_KEY_MISMATCH"; // stored aggregates were keyed under another fingerprint key

// What a read of the run ledger can find wrong with a stream. These are never thrown: a refused stream
// yields no record and the read goes on to the run before it. The heads carry them, by code, so the run can raise
// each one by name. All three are critical.
//   LEDGER_REWRITE a stream holds a second record for its run, with different bytes, ingested after the first
//   LEDGER_STREAM_FLOODED a stream holds more events than any run writes, so it is not read for a record at all
//   RUN_RECORD_INVALID a run id or a `finished` time lies in the future of the time AWS set
export const LEDGER_READ_CODES = ["LEDGER_REWRITE", "LEDGER_STREAM_FLOODED", "RUN_RECORD_INVALID"] as const;
export type LedgerReadCode = (typeof LEDGER_READ_CODES)[number];

const EXIT: Readonly<Record<StateErrorCode, ExitCode>> = {
  STATE_LOCK_UNVERIFIED: ExitCode.FAILED,
  STATE_OBJECT_INVALID: ExitCode.FAILED,
  STATE_KEY_FOREIGN: ExitCode.FAILED,
  STATE_WRITE_FAILED: ExitCode.DEGRADED,
  LEDGER_MISMATCH: ExitCode.DEGRADED,
  LEDGER_WRITE_FAILED: ExitCode.DEGRADED,
  AGGREGATES_KEY_MISMATCH: ExitCode.FAILED,
  STATE_PRECONDITION_FAILED: ExitCode.DEGRADED,
  STATE_OVERWRITE_REFUSED: ExitCode.DEGRADED,
};

export class StateError extends WardenError {
  override readonly code: StateErrorCode;
  readonly key: string | undefined;
  constructor(code: StateErrorCode, message: string, options: { key?: string; cause?: unknown } = {}) {
    super(code, EXIT[code], options.key === undefined ? message : `${message} (${options.key})`, {
      cause: options.cause,
    });
    this.code = code;
    this.key = options.key;
  }
}

export class OversizedObject extends StateError {
  constructor(
    key: string,
    maxBytes: number,
    readonly etag: string | undefined,
  ) {
    super("STATE_OBJECT_INVALID", `object exceeds ${maxBytes} bytes`, { key });
  }
}

export function isStateError(e: unknown, code?: StateErrorCode): e is StateError {
  return e instanceof StateError && (code === undefined || e.code === code);
}

// AWS SDK v3 errors carry `name` (the modelled exception) and `$metadata.httpStatusCode`.
export function awsErrorName(e: unknown): string {
  if (typeof e === "object" && e !== null && "name" in e && typeof e.name === "string") return e.name;
  return "";
}

export function awsHttpStatus(e: unknown): number | undefined {
  if (typeof e !== "object" || e === null) return undefined;
  const meta = (e as { $metadata?: { httpStatusCode?: number } }).$metadata;
  return meta?.httpStatusCode;
}

// S3 conditional writes: If-None-Match on an existing key or If-Match on a moved one is 412; two in flight is 409.
export function isPreconditionFailed(e: unknown): boolean {
  const name = awsErrorName(e);
  const status = awsHttpStatus(e);
  return name === "PreconditionFailed" || name === "ConditionalRequestConflict" || status === 412 || status === 409;
}

export function isNotFound(e: unknown): boolean {
  const name = awsErrorName(e);
  return name === "NoSuchKey" || name === "NotFound" || awsHttpStatus(e) === 404;
}

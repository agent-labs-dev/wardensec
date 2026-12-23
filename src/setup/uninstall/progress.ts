// An uninstall's progress document and durable local phase receipt log.

import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { z } from "zod";
import type { RemovalScope } from "../../install/removal-target.js";
import { redactString } from "../../redact/log-text.js";
import { WINDOW_NOT_CONFIRMED_CLOSED } from "../uninstall-words.js";
import { NAMES_FILE, type NamesIo } from "./names.js";

export * from "../../footprint/uninstall-progress.js";

export const REMOVAL_PHASES = Object.freeze(["R0", "R1", "R2", "R3", "R4", "R5", "R6"] as const);
export type RemovalPhase = (typeof REMOVAL_PHASES)[number];

export const RECEIPT_EVENT_KINDS = Object.freeze([
  "intent",
  "accepted",
  "unknown",
  "verified",
  "kept",
  "absent",
  "report-error",
] as const);
export type ReceiptEventKind = (typeof RECEIPT_EVENT_KINDS)[number];

export type RemovalPath = "signed" | "stopped";

const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const SAFE_TEXT = z.string().max(1024);
const SAFE_LIST = z.array(SAFE_TEXT).max(256);

const FreezeEvidenceSchema = z
  .object({
    inputs: SAFE_LIST.optional(),
    revisions: SAFE_LIST.optional(),
    before: SAFE_TEXT.nullable().optional(),
    after: SAFE_TEXT.nullable().optional(),
  })
  .strict();

const CloseEvidenceSchema = z
  .object({
    attachments: SAFE_LIST.optional(),
    markers: SAFE_LIST.optional(),
    sample_refs: SAFE_LIST.optional(),
    ack_ref: SAFE_TEXT.nullable().optional(),
    verified_delete: z.boolean().optional(),
    verified_close: z.boolean().optional(),
  })
  .strict();

export const PhaseReceiptSchema = z
  .object({
    v: z.literal(1),
    run: z.string().min(1).max(128),
    install: z.string().regex(/^[a-z2-7]{8}$/),
    account: z.string().regex(/^[0-9]{12}$/),
    partition: z.string().regex(/^aws(?:-[a-z]+)*$/),
    region: z.string().regex(/^[a-z]{2}(?:-[a-z]+)+-[0-9]$/),
    release: SAFE_TEXT.nullable().optional(),
    approval_digest: SAFE_TEXT.nullable().optional(),
    path: z.enum(["signed", "stopped"]),
    invocation_id: z.string().min(1).max(128),
    execution_id: z.string().min(1).max(128),
    phase: z.enum(REMOVAL_PHASES),
    target: z.string().min(1).max(512),
    actor: SAFE_TEXT.nullable().optional(),
    operation_token: SAFE_TEXT.nullable().optional(),
    kind: z.enum(RECEIPT_EVENT_KINDS),
    entry_utc: z.string().regex(ISO_UTC),
    exit_utc: z.string().regex(ISO_UTC),
    monotonic_ms: z.number().int().nonnegative(),
    clock_source: z.enum(["monotonic", "injected"]),
    outcome: SAFE_TEXT.nullable().optional(),
    dependency: SAFE_TEXT.nullable().optional(),
    before: SAFE_TEXT.nullable().optional(),
    after: SAFE_TEXT.nullable().optional(),
    freeze_evidence: FreezeEvidenceSchema.nullable().optional(),
    close_evidence: CloseEvidenceSchema.nullable().optional(),
    wait_cause: SAFE_TEXT.nullable().optional(),
    operator_intervention: SAFE_TEXT.nullable().optional(),
  })
  .strict();

export type PhaseReceipt = z.infer<typeof PhaseReceiptSchema>;
export type FreezeEvidence = z.infer<typeof FreezeEvidenceSchema>;
export type CloseEvidence = z.infer<typeof CloseEvidenceSchema>;

const URL_CREDENTIALS = /\b(https?:\/\/)[^/\s@]+@/gi;
const URL_SENSITIVE_QUERY =
  /([?&](?:X-Amz-(?:Signature|Credential|Security-Token)|Signature|AWSAccessKeyId|Security-Token|Token|AccessToken|SessionToken|Secret|Key|Password|Auth)=)[^&\s#]*/gi;

export function sanitizeReceiptText(value: string, max = 512): string {
  return redactString(
    value.slice(0, 4096).replace(URL_CREDENTIALS, "$1[REDACTED]@").replace(URL_SENSITIVE_QUERY, "$1[REDACTED]"),
  )
    .replace(/[^\x20-\x7e]/g, "?")
    .slice(0, max);
}

const cleanOpt = (value: string | null | undefined, max = 512): string | null | undefined =>
  value === undefined ? undefined : value === null ? null : sanitizeReceiptText(value, max);

const cleanList = (values: readonly string[] | undefined): string[] | undefined =>
  values === undefined ? undefined : values.slice(0, 256).map((v) => sanitizeReceiptText(v, 512));

export const phaseReceiptsFile = (dir: string, install: string, path: RemovalPath): string =>
  join(dir, install, `uninstall-${path}-receipts.ndjson`);

export interface PhaseReceiptBinding {
  readonly scope: RemovalScope;
  readonly path: RemovalPath;
  readonly run: string;
  readonly release?: string | null;
  readonly approval_digest?: string | null;
  readonly actor?: string | null;
  readonly invocation_id?: string;
  readonly execution_id?: string;
  readonly now?: () => number;
  readonly monotonicMs?: () => number;
}

export interface PhaseReceiptInput {
  readonly phase: RemovalPhase;
  readonly target: string;
  readonly kind: ReceiptEventKind;
  readonly operation_token?: string | null;
  readonly entry_ms?: number;
  readonly exit_ms?: number;
  readonly monotonic_ms?: number;
  readonly outcome?: string | null;
  readonly dependency?: string | null;
  readonly before?: string | null;
  readonly after?: string | null;
  readonly freeze_evidence?: FreezeEvidence | null;
  readonly close_evidence?: CloseEvidence | null;
  readonly wait_cause?: string | null;
  readonly operator_intervention?: string | null;
}

export interface PhaseReceiptReadResult {
  readonly state: "absent" | "read" | "corrupt";
  readonly receipts: readonly PhaseReceipt[];
  readonly corrupt: number;
  readonly detail?: string;
}

export interface CompatibleRemovalReceipts extends PhaseReceiptReadResult {
  readonly legacyPresent: boolean;
  readonly legacyApprovalPresent: boolean;
  readonly legacyNamesPresent: boolean;
}

const MAX_RECEIPT_FILE_BYTES = 8 * 1024 * 1024;
const utcIso = (ms: number): string => new Date(ms).toISOString();

export function readPhaseReceipts(
  io: NamesIo,
  dir: string,
  scope: RemovalScope,
  path: RemovalPath,
): PhaseReceiptReadResult {
  const file = phaseReceiptsFile(dir, scope.install, path);
  const raw = io.read(file);
  if (raw === null) return { state: "absent", receipts: [], corrupt: 0 };
  if (raw.length > MAX_RECEIPT_FILE_BYTES) {
    return {
      state: "corrupt",
      receipts: [],
      corrupt: 1,
      detail: "the local phase receipt log exceeds the maximum size",
    };
  }
  const lines = raw.split("\n").filter((line) => line.length > 0);
  const receipts: PhaseReceipt[] = [];
  let corrupt = 0;
  for (const line of lines) {
    try {
      const parsed = PhaseReceiptSchema.safeParse(JSON.parse(line));
      if (
        !parsed.success ||
        parsed.data.install !== scope.install ||
        parsed.data.account !== scope.account ||
        parsed.data.region !== scope.region ||
        parsed.data.partition !== scope.partition ||
        parsed.data.path !== path
      ) {
        corrupt++;
      } else {
        receipts.push(parsed.data);
      }
    } catch {
      corrupt++;
    }
  }
  if (corrupt > 0) {
    return {
      state: "corrupt",
      receipts,
      corrupt,
      detail: `${corrupt} local phase ${corrupt === 1 ? "receipt" : "receipts"} could not be verified`,
    };
  }
  return { state: "read", receipts, corrupt: 0 };
}

/** Reads phase receipts while keeping older approval and names records readable without inventing fields. */
export function readCompatibleRemovalReceipts(
  io: NamesIo,
  dir: string,
  scope: RemovalScope,
  path: RemovalPath,
): CompatibleRemovalReceipts {
  const base = readPhaseReceipts(io, dir, scope, path);
  const approvalName = path === "stopped" ? "uninstall-stopped-approval" : "uninstall-approval";
  const targetsName = path === "stopped" ? "uninstall-stopped-targets" : "uninstall-targets";
  const legacyApprovalPresent =
    io.read(join(dir, scope.install, approvalName)) !== null || io.read(join(dir, scope.install, targetsName)) !== null;
  const legacyNamesPresent = io.read(join(dir, scope.install, NAMES_FILE)) !== null;
  return {
    ...base,
    legacyPresent: legacyApprovalPresent || legacyNamesPresent,
    legacyApprovalPresent,
    legacyNamesPresent,
  };
}

/** Atomic append-before-emit local phase receipt log bound to one removal scope and path. */
export function phaseReceiptLog(io: NamesIo, dir: string, binding: PhaseReceiptBinding) {
  const invocationId = binding.invocation_id ?? randomUUID();
  const executionId = binding.execution_id ?? randomUUID();
  const clockSource: "monotonic" | "injected" = binding.monotonicMs ? "injected" : "monotonic";
  const readMonotonic = binding.monotonicMs ?? (() => Math.max(0, Math.round(performance.now())));
  const readWall = binding.now ?? Date.now;
  const startMonotonic = readMonotonic();
  const parent = join(dir, binding.scope.install);
  const file = phaseReceiptsFile(dir, binding.scope.install, binding.path);

  const build = (input: PhaseReceiptInput): PhaseReceipt => {
    const exitMs = input.exit_ms ?? readWall();
    const entryMs = input.entry_ms ?? exitMs;
    const elapsed =
      input.monotonic_ms !== undefined
        ? Math.max(0, Math.round(input.monotonic_ms))
        : Math.max(0, Math.round(readMonotonic() - startMonotonic));
    const freeze =
      input.freeze_evidence === undefined
        ? undefined
        : input.freeze_evidence === null
          ? null
          : {
              ...(input.freeze_evidence.inputs === undefined
                ? {}
                : { inputs: cleanList(input.freeze_evidence.inputs) }),
              ...(input.freeze_evidence.revisions === undefined
                ? {}
                : { revisions: cleanList(input.freeze_evidence.revisions) }),
              ...(input.freeze_evidence.before === undefined ? {} : { before: cleanOpt(input.freeze_evidence.before) }),
              ...(input.freeze_evidence.after === undefined ? {} : { after: cleanOpt(input.freeze_evidence.after) }),
            };
    const close =
      input.close_evidence === undefined
        ? undefined
        : input.close_evidence === null
          ? null
          : {
              ...(input.close_evidence.attachments === undefined
                ? {}
                : { attachments: cleanList(input.close_evidence.attachments) }),
              ...(input.close_evidence.markers === undefined
                ? {}
                : { markers: cleanList(input.close_evidence.markers) }),
              ...(input.close_evidence.sample_refs === undefined
                ? {}
                : { sample_refs: cleanList(input.close_evidence.sample_refs) }),
              ...(input.close_evidence.ack_ref === undefined
                ? {}
                : { ack_ref: cleanOpt(input.close_evidence.ack_ref) }),
              ...(input.close_evidence.verified_delete === undefined
                ? {}
                : { verified_delete: input.close_evidence.verified_delete }),
              ...(input.close_evidence.verified_close === undefined
                ? {}
                : { verified_close: input.close_evidence.verified_close }),
            };
    return PhaseReceiptSchema.parse({
      v: 1,
      run: sanitizeReceiptText(binding.run, 128),
      install: binding.scope.install,
      account: binding.scope.account,
      partition: binding.scope.partition,
      region: binding.scope.region,
      ...(binding.release === undefined ? {} : { release: cleanOpt(binding.release) }),
      ...(binding.approval_digest === undefined ? {} : { approval_digest: cleanOpt(binding.approval_digest) }),
      path: binding.path,
      invocation_id: sanitizeReceiptText(invocationId, 128),
      execution_id: sanitizeReceiptText(executionId, 128),
      phase: input.phase,
      target: sanitizeReceiptText(input.target, 512),
      ...(binding.actor === undefined ? {} : { actor: cleanOpt(binding.actor) }),
      ...(input.operation_token === undefined ? {} : { operation_token: cleanOpt(input.operation_token) }),
      kind: input.kind,
      entry_utc: utcIso(entryMs),
      exit_utc: utcIso(exitMs),
      monotonic_ms: elapsed,
      clock_source: clockSource,
      ...(input.outcome === undefined ? {} : { outcome: cleanOpt(input.outcome) }),
      ...(input.dependency === undefined ? {} : { dependency: cleanOpt(input.dependency) }),
      ...(input.before === undefined ? {} : { before: cleanOpt(input.before) }),
      ...(input.after === undefined ? {} : { after: cleanOpt(input.after, 1024) }),
      ...(freeze === undefined ? {} : { freeze_evidence: freeze }),
      ...(close === undefined ? {} : { close_evidence: close }),
      ...(input.wait_cause === undefined ? {} : { wait_cause: cleanOpt(input.wait_cause) }),
      ...(input.operator_intervention === undefined
        ? {}
        : { operator_intervention: cleanOpt(input.operator_intervention) }),
    });
  };

  return {
    file,
    invocationId,
    executionId,
    read: () => readPhaseReceipts(io, dir, binding.scope, binding.path),
    append(input: PhaseReceiptInput): PhaseReceipt {
      const entry = build(input);
      const existing = io.read(file) ?? "";
      const prefix = existing.length === 0 || existing.endsWith("\n") ? existing : `${existing}\n`;
      const next = `${prefix}${JSON.stringify(entry)}\n`;
      if (Buffer.byteLength(next, "utf8") > MAX_RECEIPT_FILE_BYTES) {
        throw new Error("the local phase receipt log exceeded its size limit");
      }
      io.mkdir(parent);
      const tmp = `${file}.${randomUUID()}.tmp`;
      io.write(tmp, next);
      io.rename(tmp, file);
      return entry;
    },
  };
}

export function tryAppendReceipt(log: ReturnType<typeof phaseReceiptLog> | null, input: PhaseReceiptInput): void {
  if (log === null) return;
  try {
    log.append(input);
  } catch {
    // Best-effort when local storage is failing; callers never fabricate completion from a missing receipt.
  }
}

export function receiptRecorder(
  io: NamesIo,
  dir: string | undefined,
  binding: () => PhaseReceiptBinding,
): ((input: PhaseReceiptInput) => void) | undefined {
  if (dir === undefined) return undefined;
  return (input) => tryAppendReceipt(phaseReceiptLog(io, dir, binding()), input);
}

export function stoppedReceiptLog(
  names: { readonly files: NamesIo; readonly dir: string } | undefined,
  scope: RemovalScope,
  release: string | null,
  actor: string | null,
  now?: () => number,
): ReturnType<typeof phaseReceiptLog> | null {
  if (!names) return null;
  const log = phaseReceiptLog(names.files, names.dir, {
    scope,
    path: "stopped",
    run: `stopped-${scope.install}`,
    release,
    actor,
    now,
  });
  tryAppendReceipt(log, { phase: "R0", target: scope.install, kind: "verified", outcome: "approved" });
  return log;
}

export function recordStackDeleted(log: ReturnType<typeof phaseReceiptLog> | null, target: string): void {
  tryAppendReceipt(log, {
    phase: "R3",
    target,
    kind: "verified",
    outcome: "deleted",
    close_evidence: { verified_delete: true, verified_close: true },
  });
}

/**
 * Keeps what a deploy window still held when its close could not be verified (leases, attachment records, operation
 * markers) in the local removal record, and returns what the screen says instead: the reason with the plain sentence,
 * said once. A window that closed (no `close`) leaves the reason as it is.
 */
export function windowHeld(
  log: ReturnType<typeof phaseReceiptLog> | null,
  close: string | null | undefined,
  reason = "",
): string {
  if (!close) return reason;
  tryAppendReceipt(log, { phase: "R6", target: "deploy-window", kind: "report-error", outcome: close.slice(0, 1024) });
  if (reason.endsWith(WINDOW_NOT_CONFIRMED_CLOSED)) return reason;
  return reason === "" ? WINDOW_NOT_CONFIRMED_CLOSED : `${reason} ${WINDOW_NOT_CONFIRMED_CLOSED}`;
}

import { scopeInstance, stateKeys } from "../model/manifest.js";
import { type RunId, sha256Hex } from "../model/primitives.js";
import { decodeTelemetry, type RunTelemetry, TELEMETRY_MAX_BYTES } from "../obs/telemetry.js";
import type { StateStore } from "./s3.js";

export type VerdictRecordRead =
  | { readonly kind: "read"; readonly record: RunTelemetry }
  | { readonly kind: "missing" | "unreadable" | "invalid" };

export type VerdictReadFailure = Exclude<VerdictRecordRead["kind"], "read">;

export class VerdictReadError extends Error {
  constructor(
    readonly kind: VerdictReadFailure,
    readonly run: RunId,
    readonly finished: string,
    readonly checked: string,
  ) {
    super("The health verdict's scan telemetry could not be read");
  }
}

export async function readVerdictRecord(
  state: Pick<StateStore, "scope" | "getBytes">,
  run: RunId,
  expected?: { readonly sha256?: string | null | undefined; readonly profile: RunTelemetry["profile"] },
): Promise<VerdictRecordRead> {
  let bytes: Uint8Array | null;
  try {
    bytes = await state.getBytes(stateKeys.telemetry(state.scope, run), TELEMETRY_MAX_BYTES);
  } catch {
    return { kind: "unreadable" };
  }
  if (bytes === null) return { kind: "missing" };
  if (expected !== undefined && (expected.sha256 == null || sha256Hex(bytes) !== expected.sha256))
    return { kind: "invalid" };
  const decoded = decodeTelemetry(bytes);
  if (
    !decoded.ok ||
    decoded.record.run_id !== run ||
    decoded.record.instance_id !== scopeInstance(state.scope) ||
    (expected !== undefined && decoded.record.profile !== expected.profile)
  )
    return { kind: "invalid" };
  return { kind: "read", record: decoded.record };
}

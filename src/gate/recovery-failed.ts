import { withheldIdWords } from "../footprint/physical-id-words.js";
// What the failed-create recovery (recover/) and the apply path (apply/) share, so neither reaches the other's tree.
import type { Recovery } from "./recover/index.js";

/** One call of the recovery failed; the gate refuses GATE_RECOVERY_FAILED with these fields and creates no change set. */
export class RecoveryStepFailed extends Error {
  override readonly name = "RecoveryStepFailed";
  constructor(
    readonly call: string,
    readonly resource: string,
    readonly why: string,
    readonly removed: readonly string[] = [],
  ) {
    super(`${call} of ${resource} failed: ${why}`);
  }
}

export function whyOf(e: unknown): string {
  if (e instanceof RecoveryStepFailed) return e.why;
  if (e instanceof Error && e.name === "AwsError") return e.message;
  return e instanceof Error ? e.name : "an unreadable error";
}

export const removedLines = (recovery: Recovery): string[] =>
  recovery.kept
    .filter((k) => k.removal !== "none")
    .map((k) => `${k.logical_id} (${k.resource_type}) ${withheldIdWords(k.physical_id) ?? k.physical_id}`);

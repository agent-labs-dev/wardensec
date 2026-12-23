import {
  ambiguousCloudFormationReply,
  type CloudFormationObservation,
  CloudFormationOutcomeUnknown,
  cloudFormationPreEffectRefusal,
  readCloudFormationOutcome,
  reconcileRecordedCloudFormationRequest,
} from "./cfn-reconciliation.js";
import type { CFN_RECONCILIATION } from "./cfn-reconciliation-table.js";

// The one send path for a CloudFormation mutation whose reply can be lost: record first, settle a lost reply only
// by exact-identity readback, and reconcile a recorded request before any send on restart. Never a second send.

export type GuardedCloudFormationOperation = keyof typeof CFN_RECONCILIATION;

export interface GuardedCloudFormationSend<T> {
  readonly operation: GuardedCloudFormationOperation;
  /** The exact resource the send acts on: a stack ARN, a change set ARN, or a stack set id. */
  readonly target: string;
  /** Persists the exact request before the send; false means an earlier session recorded it (a restart). */
  readonly recordIntent?: () => boolean;
  /** Releases the recorded request after a single authoritative pre-effect refusal. */
  readonly discardRejected?: () => void;
  /** Marks the recorded request acknowledged once AWS has answered the send. */
  readonly onAcknowledged?: (sent: T) => void;
  readonly send: () => Promise<T>;
  /** Exact-identity readback: accepted, proven notPresent, or null when the read cannot tell yet. */
  readonly read: () => Promise<CloudFormationObservation<T>>;
  readonly sleep: (ms: number) => Promise<void>;
  /** On a restart whose readback proves the recorded request was never accepted: may the saved request be sent? */
  readonly authorizeResend?: () => Promise<boolean>;
}

export async function guardedCloudFormationSend<T>(input: GuardedCloudFormationSend<T>): Promise<T> {
  const first = input.recordIntent ? input.recordIntent() : true;
  if (!first) {
    return reconcileRecordedCloudFormationRequest({
      operation: input.operation,
      target: input.target,
      read: input.read,
      sleep: input.sleep,
      ...(input.authorizeResend
        ? {
            replay: {
              operation: input.operation,
              authorize: input.authorizeResend,
              sendSavedRequest: async () => {
                const sent = await input.send();
                acknowledge(input, sent);
                return sent;
              },
            },
          }
        : {}),
    });
  }
  let sent: T;
  try {
    sent = await input.send();
  } catch (error) {
    // A port under this one may already have held its outcome unknown for want of a reader; this layer's
    // readback still gets its chance before the unknown stands.
    if (error instanceof CloudFormationOutcomeUnknown) {
      try {
        return await readCloudFormationOutcome({
          operation: input.operation,
          target: input.target,
          read: input.read,
          sleep: input.sleep,
        });
      } catch {
        throw error;
      }
    }
    if (!ambiguousCloudFormationReply(error)) {
      if (cloudFormationPreEffectRefusal(error)) {
        try {
          input.discardRejected?.();
        } catch {
          // Preserve the provider's refusal. A request that cannot be released still prevents another send.
        }
      }
      throw error;
    }
    return readCloudFormationOutcome({
      sendFailure: error,
      operation: input.operation,
      target: input.target,
      read: input.read,
      sleep: input.sleep,
    });
  }
  acknowledge(input, sent);
  return sent;
}

function acknowledge<T>(input: GuardedCloudFormationSend<T>, sent: T): void {
  try {
    input.onAcknowledged?.(sent);
  } catch (error) {
    throw new CloudFormationOutcomeUnknown(input.operation, input.target, error);
  }
}

/** A readback for a door that holds no reader for this operation: every outcome stays unknown, never a resend. */
export function unreadCloudFormationOutcome<T>(): Promise<CloudFormationObservation<T>> {
  return Promise.resolve(null);
}

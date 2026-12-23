import { AwsError, TransportError } from "../awslite/http.js";
import { CFN_OUTCOME_DELAY_MS, CFN_OUTCOME_READS, CFN_RECONCILIATION } from "./cfn-reconciliation-table.js";

export class CloudFormationOutcomeUnknown extends Error {
  override readonly name = "CloudFormationOutcomeUnknown";
  readonly code = "CFN_OUTCOME_UNKNOWN";
  readonly #sendFailure: unknown;

  constructor(
    readonly operation: string,
    readonly target: string,
    cause?: unknown,
    sendFailure?: unknown,
  ) {
    super(`CloudFormation ${operation} acceptance is unknown for ${target}. The saved request was retained.`, {
      cause,
    });
    this.#sendFailure = sendFailure;
  }

  get sendFailure(): unknown {
    return this.#sendFailure;
  }
}

export class CloudFormationProposalApprovalMismatch extends Error {
  override readonly name = "CloudFormationProposalApprovalMismatch";
  readonly code = "BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH";

  constructor(cause?: unknown) {
    super("The saved request does not match its approval.", { cause });
  }
}

const transportFailureNames = new Set([
  "Timeout",
  "TimeoutError",
  "RequestTimeout",
  "RequestTimeoutException",
  "NetworkingError",
  "AbortError",
  "ECONNRESET",
  "ECONNREFUSED",
  "ECONNABORTED",
  "EPIPE",
  "ETIMEDOUT",
  "EAI_AGAIN",
  "ENETUNREACH",
  "EHOSTUNREACH",
  "UND_ERR_SOCKET",
  "UND_ERR_CONNECT_TIMEOUT",
]);

export function ambiguousCloudFormationReply(error: unknown): boolean {
  if (error instanceof TransportError) return error.failure === "deadline" || error.failure === "network";
  if (error instanceof AwsError) return error.status >= 500;
  if (!(error instanceof Error)) return false;
  const { code, httpStatus } = error as { code?: unknown; httpStatus?: unknown };
  if (typeof httpStatus === "number") return httpStatus >= 500;
  return transportFailureNames.has(typeof code === "string" ? code : error.name);
}

/** Only a single authoritative pre-effect rejection releases a write-ahead request. */
export function cloudFormationPreEffectRefusal(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  const { code, httpStatus, attempts } = error as { code?: string; httpStatus?: number; attempts?: number };
  const status = error instanceof AwsError ? error.status : httpStatus;
  return (
    (attempts === undefined || attempts === 1) &&
    typeof status === "number" &&
    status >= 400 &&
    status < 500 &&
    code !== undefined &&
    /^(?:AccessDenied(?:Exception)?|UnauthorizedOperation|ValidationError|InsufficientCapabilities(?:Exception)?|ChangeSetNotFound(?:Exception)?)$/.test(
      code,
    )
  );
}

export type CloudFormationObservation<T> = { readonly accepted: T } | { readonly notPresent: true } | null;

interface OutcomeReads<T> {
  operation: string;
  target: string;
  read: () => Promise<CloudFormationObservation<T>>;
  sleep: (ms: number) => Promise<void>;
  sendFailure?: unknown;
}

async function observeCloudFormationOutcome<T>(input: OutcomeReads<T>) {
  let failure: unknown;
  let observation: CloudFormationObservation<T> = null;
  for (let read = 0; read < CFN_OUTCOME_READS; read++) {
    if (read !== 0) await input.sleep(CFN_OUTCOME_DELAY_MS);
    try {
      observation = await input.read();
      if (observation && "accepted" in observation) return { observation };
    } catch (error) {
      if (error instanceof CloudFormationOutcomeUnknown) throw error;
      failure = error;
      observation = null;
      if (
        (error instanceof AwsError && error.kind === "denied") ||
        (error instanceof Error && (error as { httpStatus?: number }).httpStatus === 403)
      )
        break;
    }
  }
  return { observation, failure };
}

export async function readCloudFormationOutcome<T>(input: OutcomeReads<T>): Promise<T> {
  const { observation, failure } = await observeCloudFormationOutcome(input);
  if (observation && "accepted" in observation) return observation.accepted;
  throw new CloudFormationOutcomeUnknown(input.operation, input.target, failure, input.sendFailure);
}

type GuardedCloudFormationOperation = keyof typeof CFN_RECONCILIATION;

/** Resolve an outstanding request before issuing any send in the current session. */
export async function reconcileRecordedCloudFormationRequest<T>(input: {
  operation: string;
  target: string;
  read: () => Promise<CloudFormationObservation<T>>;
  sleep: (ms: number) => Promise<void>;
  replay?: {
    operation: GuardedCloudFormationOperation;
    authorize: () => Promise<boolean>;
    sendSavedRequest: () => Promise<T>;
  };
}): Promise<T> {
  const { observation, failure } = await observeCloudFormationOutcome(input);
  if (observation && "accepted" in observation) return observation.accepted;
  const { replay } = input;
  if (
    observation === null ||
    !replay ||
    replay.operation !== input.operation ||
    CFN_RECONCILIATION[replay.operation].resend === "never"
  )
    throw new CloudFormationOutcomeUnknown(input.operation, input.target, failure);
  try {
    if (await replay.authorize()) return await replay.sendSavedRequest();
  } catch (error) {
    const code = error instanceof Error ? (error as { code?: string }).code : undefined;
    if (
      CFN_RECONCILIATION[replay.operation].resend === "same-token" &&
      (code === "TokenAlreadyExists" || (replay.operation === "ExecuteChangeSet" && code === "InvalidChangeSetStatus"))
    )
      return readCloudFormationOutcome(input);
    throw new CloudFormationOutcomeUnknown(input.operation, input.target, error);
  }
  throw new CloudFormationOutcomeUnknown(input.operation, input.target, failure);
}

export async function startObservedStackOperation(
  start: () => Promise<void>,
  port: {
    stackOperation(ref: import("./deploy-window.js").StackRef): Promise<string | null>;
    sleep(ms: number): Promise<void>;
  },
  ref: import("./deploy-window.js").OperationRef,
  replay?: {
    operation: keyof typeof CFN_RECONCILIATION;
    authorize?: () => Promise<boolean>;
    stackId?: string;
  },
): Promise<void> {
  try {
    await start();
  } catch (error) {
    if (!ambiguousCloudFormationReply(error)) throw error;
    const operation = error instanceof AwsError ? error.operation : (error as { action?: string }).action;
    // Failed reads inside the caller's pre-dispatch checks cannot start a stack operation.
    if (operation !== undefined && !Object.hasOwn(CFN_RECONCILIATION, operation)) throw error;
    const exact = ref.exact ?? (replay?.stackId ? { stackId: replay.stackId, owner: "" } : undefined);
    const evidenceRef = exact ? { ...ref, exact } : ref;
    const authorize = replay?.authorize;
    await reconcileRecordedCloudFormationRequest({
      operation: operation ?? replay?.operation ?? "stack operation",
      target: exact?.stackId ?? ref.stack,
      sleep: (ms: number) => port.sleep(ms),
      async read() {
        return (await port.stackOperation(evidenceRef)) === ref.token ? { accepted: undefined } : null;
      },
      ...(exact && replay && authorize
        ? { replay: { operation: replay.operation, authorize, sendSavedRequest: start } }
        : {}),
    });
  }
}

import { AwsError } from "../awslite/http.js";
import { STACK_NAMES } from "../install/contract.js";
import type { WindowRefusal } from "../install/deploy-window.js";
import { closedMember, logId } from "../obs/fields.js";
import { type ObsLine, obsLine } from "../obs/line.js";
import { GATE_OPS } from "./api.js";
import type { GateFunction } from "./functions.js";

// What a gate function's catch-all knows about the error it caught: the stage that threw, the error's class and, for an
// AWS answer, its code, service and HTTP status. Each is a closed member or a number, so neither the log line nor the
// refusal carries a value: an error's message is written only when it is one of the gate's own configuration errors,
// and then only the variable it names.

/** Where a gate function threw before or while it answered. */
export const FOLD_STAGES = ["config", "ports", "authority", "construction", "operation"] as const;
export type FoldStage = (typeof FOLD_STAGES)[number];

const STAGE_WORDS: Readonly<Record<FoldStage, string>> = {
  config: "could not read its configuration",
  ports: "could not build its AWS ports",
  authority: "could not name its ledger bucket",
  construction: "could not build its handler",
  operation: "failed while it ran the operation",
};

const ERROR_CLASSES = [
  "GateConfigError",
  "HandsConfigError",
  "RetireConfigError",
  "EnvironmentError",
  "AwsError",
  "TransportError",
  "SigningError",
  "XmlError",
  "JsonError",
  "ShapeError",
  "ProtocolInputError",
  "PageLimitError",
  "FunctionError",
  "CanonError",
  "PullThroughError",
  "ZodError",
  "TypeError",
  "RangeError",
  "SyntaxError",
  "ReferenceError",
  "Error",
] as const;

const AWS_CODES = [
  "AccessDenied",
  "AccessDeniedException",
  "AllAccessDisabled",
  "ExpiredToken",
  "ExpiredTokenException",
  "InvalidAccessKeyId",
  "InvalidClientTokenId",
  "InvalidToken",
  "SignatureDoesNotMatch",
  "UnrecognizedClientException",
  "NoSuchBucket",
  "NoSuchKey",
  "NotFound",
  "PermanentRedirect",
  "AuthorizationHeaderMalformed",
  "ResourceNotFoundException",
  "ValidationError",
  "ValidationException",
  "Throttling",
  "ThrottlingException",
  "TooManyRequestsException",
  "SlowDown",
  "RequestTimeout",
  "InternalError",
  "InternalFailure",
  "ServiceUnavailable",
  "KMSAccessDeniedException",
  "NoSuchEntity",
] as const;

const AWS_SERVICES = [
  "s3",
  "cloudformation",
  "iam",
  "sts",
  "lambda",
  "ec2",
  "eks",
  "secretsmanager",
  "sns",
  "kms",
  "ecr",
] as const;

/** The variables a gate function reads, by name: the only text of an error message a refusal repeats. */
const CONFIG_VARIABLES = [
  "GENESIS_HASH",
  "RELEASE_BUCKET",
  "AUTHORITY_BUCKET",
  "CLUSTER_ARN",
  "INSTALL_ID",
  "HOME_REGION",
  "OWNER_EMAIL",
  "AWS_REGION",
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_SESSION_TOKEN",
] as const;
const CONFIG_CLASSES = new Set(["GateConfigError", "HandsConfigError", "RetireConfigError", "EnvironmentError"]);

export interface FoldFailure {
  readonly stage: FoldStage;
  readonly error_class: (typeof ERROR_CLASSES)[number] | "other";
  readonly aws_service: (typeof AWS_SERVICES)[number] | "other" | null;
  readonly aws_code: (typeof AWS_CODES)[number] | "other" | null;
  readonly http_status: number | null;
  readonly variable: (typeof CONFIG_VARIABLES)[number] | "other" | null;
}

/** What `get` reads off a caught value, or undefined when the value throws as it is read. */
function readOff<T>(get: () => T): T | undefined {
  try {
    return get();
  } catch {
    return undefined;
  }
}

function classOf(e: unknown): string {
  if (typeof e !== "object" || e === null) return "";
  const ctor = readOff(() => (e as { constructor?: { name?: unknown } }).constructor?.name);
  const own = typeof ctor === "string" ? ctor : "";
  const named = own === "Error" ? readOff(() => (e as { name?: unknown }).name) : undefined;
  return typeof named === "string" ? named : own;
}

/** The closed facts of an error caught at `stage`. It never throws: a fact that cannot be read is "other" or null. */
export function foldFailure(stage: FoldStage, e: unknown): FoldFailure {
  const error_class = closedMember(ERROR_CLASSES, classOf(e));
  const aws = readOff(() => e instanceof AwsError) ? (e as AwsError) : null;
  const message = readOff(() => (e instanceof Error ? String(e.message) : "")) ?? "";
  const service = readOff(() => aws?.service);
  const code = readOff(() => aws?.code);
  const status = readOff(() => aws?.status);
  const variable = CONFIG_CLASSES.has(error_class)
    ? closedMember(CONFIG_VARIABLES, /^([A-Z][A-Z0-9_]{1,39}) is /.exec(message)?.[1])
    : null;
  return {
    stage,
    error_class,
    aws_service: aws === null ? null : closedMember(AWS_SERVICES, service),
    aws_code: aws === null ? null : closedMember(AWS_CODES, code),
    http_status: typeof status === "number" && Number.isInteger(status) ? status : null,
    variable: variable === "other" ? null : variable,
  };
}

/** The refusal's detail: who failed, at which stage, and the closed facts of why. */
export function foldDetail(who: string, f: FoldFailure): string {
  const facts = [
    f.error_class,
    ...(f.variable === null ? [] : [`${f.variable} is not set or not well formed`]),
    ...(f.aws_code === null ? [] : [`${f.aws_service ?? "aws"} ${f.aws_code}`]),
    ...(f.http_status === null ? [] : [`HTTP ${f.http_status}`]),
  ];
  return `${who} ${STAGE_WORDS[f.stage]} (stage ${f.stage}: ${facts.join(", ")}); its log group holds the same line`;
}

/** One error line for a caught failure: the function, the operation and the closed facts, never a value. */
export function logFoldFailure(
  log: Pick<ReturnType<typeof obsLine>, "error">,
  fn: GateFunction,
  op: string,
  f: FoldFailure,
): void {
  log.error("install_gate.fold_failed", {
    fn,
    op: closedMember([...GATE_OPS, "none"], op),
    stage: f.stage,
    error_class: f.error_class,
    aws_service: f.aws_service,
    aws_code: f.aws_code,
    http_status: f.http_status,
    variable: f.variable,
  });
}

const applierLog = obsLine({ component: "gate" });

/** The deploy window did not open for the applier. Its caller sees only "refused"; the line names the closed code. */
export function logApplierWindowRefused(code: WindowRefusal["code"], log: Pick<ObsLine, "warn"> = applierLog): void {
  log.warn("install_gate.refused", { fn: "applier", code });
}

/** The applier's codes for a rollback that it did not continue. */
export const APPLIER_ROLLBACK_REPLIES = [
  "APPLIER_THROTTLED",
  "APPLIER_ROLLBACK_UNPROVEN",
  "APPLIER_ATTEMPT_UNSETTLED",
  "APPLIER_BUSY",
  "APPLIER_CFN_OUTCOME_UNKNOWN",
  "APPLIER_HOSTING_UNREAD",
  "APPLIER_REQUEST_INVALID",
] as const;

/** Why a rollback was not continued, by a fixed code. The stack waits for a later request. */
export class RollbackNotContinued extends Error {
  constructor(
    readonly code:
      | (typeof APPLIER_ROLLBACK_REPLIES)[number]
      /** The call failed, or the applier did. */
      | "APPLIER_UNAVAILABLE"
      | "APPLIER_REPLY_UNREAD"
      /** The request could not be recorded, so it was not sent. */
      | "GATE_ATTEMPT_UNRECORDED",
  ) {
    super(`the rollback was not continued: ${code}`);
  }
}

/**
 * An unfinished rollback was not continued. `at` is null when no stack was read yet. A stack outside the fixed names
 * holds estate text: "other".
 */
export function logRollbackNotContinued(
  at: { readonly stack: string; readonly region: string } | null,
  e: unknown,
  log: Pick<ObsLine, "warn"> = applierLog,
): void {
  log.warn("install_gate.refused", {
    fn: "head",
    op: "continue-rollback",
    ...(at === null
      ? {}
      : { stack: closedMember(Object.values(STACK_NAMES), at.stack), region: logId("region", at.region) }),
    ...(e instanceof RollbackNotContinued ? { code: e.code } : foldFailure("operation", e)),
  });
}

/** The approved sign-in settings were not read, so the edge stack waits. The line holds the closed facts. */
export function logSignInUnread(op: "deploy" | "reconcile", e: unknown, log: Pick<ObsLine, "warn"> = applierLog): void {
  log.warn("install_gate.refused", {
    fn: "head",
    op,
    stack: STACK_NAMES.edge,
    code: "GATE_PARAM_NOT_READ",
    ...foldFailure("operation", e),
  });
}

/** The applier's catch-all. Its caller sees one code for every unread answer; the line holds the closed facts. */
export function logApplierFailure(e: unknown, log: Pick<ObsLine, "error"> = applierLog): void {
  log.error("install_gate.refused", { fn: "applier", ...foldFailure("operation", e) });
}

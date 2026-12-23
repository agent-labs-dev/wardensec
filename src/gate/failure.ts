import { AwsError } from "../awslite/http.js";
import { closedMember } from "../obs/fields.js";
import type { obsLine } from "../obs/line.js";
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

function classOf(e: unknown): string {
  if (typeof e !== "object" || e === null) return "";
  const ctor = (e as { constructor?: { name?: unknown } }).constructor;
  const own = typeof ctor?.name === "string" ? ctor.name : "";
  const named = (e as { name?: unknown }).name;
  return own === "Error" && typeof named === "string" ? named : own;
}

/** The closed facts of an error caught at `stage`. */
export function foldFailure(stage: FoldStage, e: unknown): FoldFailure {
  const error_class = closedMember(ERROR_CLASSES, classOf(e));
  const aws = e instanceof AwsError ? e : null;
  const message = e instanceof Error ? e.message : "";
  const variable = CONFIG_CLASSES.has(error_class)
    ? closedMember(CONFIG_VARIABLES, /^([A-Z][A-Z0-9_]{1,39}) is /.exec(message)?.[1])
    : null;
  return {
    stage,
    error_class,
    aws_service: aws === null ? null : closedMember(AWS_SERVICES, aws.service),
    aws_code: aws === null ? null : closedMember(AWS_CODES, aws.code),
    http_status: aws !== null && Number.isInteger(aws.status) ? aws.status : null,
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

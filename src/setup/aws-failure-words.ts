import { AwsError } from "../awslite/http.js";
import { isAccessDenied } from "../install/aws.js";
import { AwsCallError, isThrottleCode } from "../install/aws-call.js";
import { VENDOR_CONTACT } from "../install/vendor-contact.js";
import { awsMessageLine } from "../redact/log-text.js";

export const AWS_FAILURE_CODES = {
  request: [
    "ValidationError",
    "ValidationException",
    "InvalidParameter",
    "InvalidParameterException",
    "InvalidParameterValue",
    "InvalidParameterValueException",
    "InvalidParameterCombination",
    "MissingParameter",
    "MissingRequiredParameter",
    "MalformedInput",
    "MalformedQueryString",
    "SerializationException",
    "InsufficientCapabilities",
    "InsufficientCapabilitiesException",
  ],
  temporary: [
    "InternalError",
    "InternalFailure",
    "InternalServerError",
    "ServiceUnavailable",
    "ServiceUnavailableException",
    "ServiceException",
    "BadGateway",
    "GatewayTimeout",
    "SlowDown",
  ],
  access: ["Forbidden", "ForbiddenException"],
  quota: [
    "LimitExceeded",
    "ServiceQuotaExceededException",
    "QuotaExceededException",
    "TooManyStacks",
    "StackLimitExceeded",
    "AccountLimitExceeded",
    "ResourceLimitExceeded",
    "LimitExceededException",
  ],
  conflict: [
    "AlreadyExists",
    "AlreadyExistsException",
    "TokenAlreadyExists",
    "InvalidChangeSetStatus",
    "ResourceInUse",
    "ResourceInUseException",
    "OperationInProgressException",
  ],
} as const;

export type AwsFailureClass = keyof typeof AWS_FAILURE_CODES | "unknown";

export function awsFailureClass(error: AwsCallError): AwsFailureClass {
  if (error.httpStatus === 429 || (error.httpStatus !== null && error.httpStatus >= 500 && error.httpStatus <= 599))
    return "temporary";
  const { code } = error;
  if (isAccessDenied(error)) return "access";
  for (const [kind, codes] of Object.entries(AWS_FAILURE_CODES) as [
    keyof typeof AWS_FAILURE_CODES,
    readonly string[],
  ][]) {
    if (codes.includes(code)) return kind;
  }
  return isThrottleCode(code) ? "temporary" : "unknown";
}

const SUPPORT = `Send the failure and the run record to ${VENDOR_CONTACT.support}.`;
const PRODUCT_FAULT = "Warden built the request that AWS refused. The fault is in this release.";
const SAME_STOP = "Running this release again will stop at the same place.";
export const AWS_WAIT_TO_RESUME = "Wait for AWS to recover, then resume.";

const AWS_OPERATION_PREFIX = "AWS operation: ";
const AWS_CODE_PREFIX = "AWS error code: ";
export const AWS_MESSAGE_PREFIX = "AWS message: ";

export const isAwsFailureFact = (line: string): boolean =>
  [AWS_OPERATION_PREFIX, AWS_CODE_PREFIX, AWS_MESSAGE_PREFIX].some((prefix) => line.startsWith(prefix));

export function awsFailureFacts(step: string, error: AwsCallError): string[] {
  return [
    step,
    `${AWS_OPERATION_PREFIX}${error.service}:${error.action}`,
    `${AWS_CODE_PREFIX}${error.code}`,
    `${AWS_MESSAGE_PREFIX}${awsMessageLine(error.providerMessage ?? "") || "AWS supplied no message."}`,
  ];
}

/** A read failure can name the request without including any provider message or request data. */
export function awsReadFailure(service: string, operation: string, error: unknown): string {
  const status =
    error instanceof AwsCallError ? error.httpStatus : error instanceof AwsError ? error.status : undefined;
  const code = error instanceof AwsCallError || error instanceof AwsError ? error.code : undefined;
  const safeCode =
    code && /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/.test(code) && awsMessageLine(code) === code ? code : "Unknown";
  const statusText = typeof status === "number" ? `HTTP ${status}` : "HTTP status unavailable";
  return `${service}:${operation} (${statusText}, ${safeCode})`;
}

type FailureContext = {
  readonly resume: string;
  readonly permissionSource?: string;
  readonly principal?: string;
  readonly conflict?: readonly string[];
} & (
  | { readonly command: "setup"; readonly remove?: string }
  | { readonly command: "upgrade" }
  | { readonly command: "uninstall"; readonly progress: readonly string[]; readonly remove: string }
);

export function awsFailureLines(step: string, error: AwsCallError, context: FailureContext): string[] {
  const facts = awsFailureFacts(step, error);
  const resume = `Resume with ${context.resume}.`;
  switch (awsFailureClass(error)) {
    case "request":
      return context.command === "uninstall"
        ? [
            ...facts,
            `Removal stopped at this step. ${SAME_STOP}`,
            PRODUCT_FAULT,
            ...context.progress,
            "Warden will make no further removal changes until you use a fixed release.",
            SUPPORT,
          ]
        : [
            ...facts,
            SAME_STOP,
            PRODUCT_FAULT,
            SUPPORT,
            ...(context.command === "setup" && context.remove
              ? [`To remove what was installed, run ${context.remove}.`]
              : []),
          ];
    case "temporary":
      return [...facts, AWS_WAIT_TO_RESUME, resume];
    case "access": {
      const principal = /\b(?:User|Principal):\s+(arn:[^\s,;]+)/i.exec(error.providerMessage ?? "")?.[1];
      return [
        ...facts,
        `Refused action: ${error.deniedAction ?? `${error.service}:${error.action}`}`,
        `Refused principal: ${principal === undefined ? (context.principal ?? "AWS did not identify the principal.") : awsMessageLine(principal)}`,
        `Permission source: ${context.permissionSource ?? "The role named for this operation in the approved plan."}`,
        "The environment may be partly changed.",
        `After the permission is fixed, resume with ${context.resume}.`,
      ];
    }
    case "quota":
      return [...facts, "Check the quota named in the AWS message, then resume.", resume];
    case "conflict":
      return [...facts, ...(context.conflict ?? [resume])];
    case "unknown":
      return [
        ...facts,
        resume,
        context.command === "uninstall"
          ? `If removal stops at this step again, send the failure and run record to ${VENDOR_CONTACT.support} before running ${context.remove} again.`
          : context.command === "setup" && context.remove
            ? `If it stops at this step again, remove what was installed with ${context.remove}.`
            : SUPPORT,
      ];
  }
}

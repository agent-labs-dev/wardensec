import { readErrorCode } from "../authority/kernel/read.js";
import { AwsError } from "../awslite/http.js";
import { closedMember, logId } from "../obs/fields.js";
import { type ObsLine, obsLine } from "../obs/line.js";

// The applier's log lines. Its functions run in the hub with no pod log beside them, so an answer nobody can explain
// is explained here: by a closed code, an AWS error code and an HTTP status. Never the answer's detail, an error's
// message, an ARN, a stack or a parameter.

export type ApplierFunction = "apply" | "fuse";

const APPLIER_OPS = [
  "deploy",
  "outcome",
  "verify-unsent",
  "bootstrap-close-status",
  "close-bootstrap",
  "continue-rollback",
  "reconcile-regional-audit",
  "reconcile-member",
] as const;

const ERROR_CLASSES = [
  "AwsError",
  "TransportError",
  "SigningError",
  "XmlError",
  "JsonError",
  "ShapeError",
  "ProtocolInputError",
  "PageLimitError",
  "EnvironmentError",
  "CanonError",
  "TypeError",
  "RangeError",
  "SyntaxError",
  "ReferenceError",
  "Error",
] as const;

const AWS_SERVICES = ["s3", "cloudformation", "iam", "sts", "lambda", "events", "organizations"] as const;

const applierLog = (): ObsLine => obsLine({ component: "applier" });

/** The operation a request names, closed: a request that names none asks for a deployment. */
function opOf(request: unknown): (typeof APPLIER_OPS)[number] | "other" {
  const op = typeof request === "object" && request !== null ? (request as { op?: unknown }).op : undefined;
  return op === undefined ? "deploy" : closedMember(APPLIER_OPS, op);
}

/** The error behind an answer that cannot say why, or behind no answer at all, in closed facts. */
export function logApplierFailure(fn: ApplierFunction, e: unknown): void {
  const aws = e instanceof AwsError ? e : null;
  applierLog().error("applier.failed", {
    fn,
    error_class: closedMember(ERROR_CLASSES, e instanceof Error ? e.constructor.name : undefined),
    aws_service: aws === null ? null : closedMember(AWS_SERVICES, aws.service),
    aws_code: aws === null ? null : logId("aws_error_code", readErrorCode(aws)),
    http_status: aws !== null && Number.isInteger(aws.status) ? aws.status : null,
    aws_request_id: aws === null || aws.requestId === null ? null : logId("aws_request_id", aws.requestId),
  });
}

/** One invocation: the answer goes back exactly as it came, and one line says what it was. */
export async function answered<T>(
  fn: ApplierFunction,
  request: unknown,
  run: () => Promise<T>,
  now: () => number = Date.now,
): Promise<T> {
  const began = now();
  let answer: T;
  try {
    answer = await run();
  } catch (e) {
    logApplierFailure(fn, e);
    throw e;
  }
  const { ok, code } = (typeof answer === "object" && answer !== null ? answer : {}) as {
    ok?: unknown;
    code?: unknown;
  };
  const line = {
    fn,
    op: fn === "fuse" ? null : opOf(request),
    ok: ok === true,
    code: typeof code === "string" ? logId("warden_code", code) : null,
    ms: Math.max(0, now() - began),
  };
  if (line.ok) applierLog().info("applier.answered", { ...line });
  else applierLog().warn("applier.answered", { ...line });
  return answer;
}

import { sweep } from "../../redact/redact.js";

const STATUS_LABELS: Readonly<Record<number, string>> = {
  400: "BadRequest",
  403: "Forbidden",
  404: "NotFound",
  422: "Invalid",
  500: "InternalError",
};

export function statusRefusal(status: number): string {
  const label = STATUS_LABELS[status];
  return `refused (${status}${label === undefined ? "" : ` ${label}`})`;
}

const DEPLOYMENT_REASONS: readonly string[] = [
  "MinimumReplicasAvailable",
  "MinimumReplicasUnavailable",
  "NewReplicaSetAvailable",
  "NewReplicaSetCreated",
  "FoundNewReplicaSet",
  "ReplicaSetUpdated",
  "ProgressDeadlineExceeded",
  "ReplicaSetCreateError",
  "FailedCreate",
];

export function deploymentReason(v: unknown): string | null {
  return typeof v === "string" && DEPLOYMENT_REASONS.includes(v) ? v : null;
}

export function kubeDetail(detail: string): string {
  return /^[ -~]*$/.test(detail) ? sweep(detail).text.slice(0, 1024) : "(unprintable)";
}

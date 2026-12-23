import { awsReceiptClean, type ClusterView } from "../../cluster/view.js";
import { ROW_LABELS } from "../../posture/assurance.js";
import type { AssuranceRead } from "../pages/assurance.js";

/**
 * The cluster's audit log, answered once for every page that speaks of it. Two different facts share the name: whether
 * Warden read the audit log's records (a read of the log group), and whether the cluster's logging setting was read
 * (what EKS says is switched on). A page that says "complete" of one and "not read" of the other is not contradicting
 * itself, but only if it says which. Both answers come from here.
 */
export type AuditSetting = "on" | "off" | "unread";
export type AuditLogs = "read" | "partly" | "none";

/** The logging setting as How this install is set up holds it; undefined when that panel was not read at all. */
export function auditSettingOf(rows: AssuranceRead): AuditSetting | undefined {
  if (rows === null || rows === "none") return undefined;
  const row = rows.find((r) => r.id === "cluster_audit_log");
  if (row === undefined) return undefined;
  return row.unread === true ? "unread" : row.value === "on" ? "on" : "off";
}

/** Whether the audit log's records were read for one cluster, by its own AWS-side receipts. */
export function auditLogsOf(c: Pick<ClusterView, "aws">): AuditLogs {
  const mine = c.aws.receipts.filter((r) => r.collector === "eks-audit");
  if (mine.length === 0) return "none";
  return mine.every(awsReceiptClean) ? "read" : "partly";
}

export const AUDIT_LOG_WORDS = Object.freeze({
  logs: {
    read: "The audit log's records were read.",
    partly: "The audit log's records were read only in part.",
    none: "No read of the audit log's records is on record for this cluster.",
  } as const,
  setting: {
    on: "Audit logging is switched on in the cluster.",
    off: "Audit logging is switched off in the cluster.",
    unread: (label: string) =>
      `The cluster's logging setting was not read, so Warden cannot say whether audit logging stays on. Install lists it as "${label}: not read". The cluster check is incomplete. Check control plane logging.`,
  },
});

/** One sentence pair for a cluster: what was read of the log, and what is known of the setting. */
export function auditLogWords(logs: AuditLogs, setting: AuditSetting | undefined): string {
  const first = AUDIT_LOG_WORDS.logs[logs];
  if (setting === undefined) return first;
  const second =
    setting === "unread"
      ? AUDIT_LOG_WORDS.setting.unread(ROW_LABELS.cluster_audit_log)
      : AUDIT_LOG_WORDS.setting[setting];
  return `${first} ${second}`;
}

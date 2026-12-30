import type { AccountId, Token } from "../model/primitives.js";
import type { SelfSignal } from "../rules/types.js";
import { isRaised } from "./case-outbox-refusal.js";
import type { CaseNoticeStatus } from "./case-outbox-status.js";

/** How long a case alert may wait before it is raised: longer than every wait between its tries together. */
export const CASE_ALERT_WAITING_MS = 3 * 3_600_000;

/**
 * REPORT_WITHHELD for each destination whose case alerts ran out of tries, were held back by the text check, or still
 * wait, and one for a record that is out of room. A failed or held alert is raised for a day after its last try or its
 * refusal, or after its commit when neither time is on record. A refusal by an earlier release, which kept no time, is
 * raised for a day after that release last wrote the record. An alert that an approver's change or an earlier alert
 * stopped is not raised, and neither is a record that could not be read.
 */
export function caseNoticeSignals(
  status: CaseNoticeStatus | "unread",
  nowMs: number,
  account: AccountId,
): SelfSignal[] {
  if (status === "unread") return [];
  const raised = new Map<Token, { why: string; count: number }>();
  const raise = (subject: Token, why: string) =>
    raised.set(subject, { why, count: (raised.get(subject)?.count ?? 0) + 1 });
  for (const n of status.notices) {
    const to = `case_alert.${n.target?.channel_id ?? "email"}`;
    const recent = isRaised(n, nowMs);
    if (recent && n.state === "failed") raise(`${to}.failed`, "given_up");
    else if (recent) raise(`${to}.refused`, "gate");
    else if (n.state === "pending" && nowMs - Date.parse(n.committed_at) >= CASE_ALERT_WAITING_MS)
      raise(`${to}.waiting`, "waiting");
  }
  if (status.atCapacity) raise("case_alert.record.full", "full");
  return [...raised]
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([subject, { why, count }]) => ({
      code: "REPORT_WITHHELD",
      account,
      subject,
      facts: { message: "notice", why, count },
    }));
}

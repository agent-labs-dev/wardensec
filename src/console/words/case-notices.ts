import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";
import { ACCOUNT_STATUS_WORDS } from "./status.js";

// The words for the "Under attack" and "Blinded" alerts a case sends: Settings › Alerts lists them all, a case page
// lists its own. Accepted means the mail service or Slack took the alert; nothing here ever says it was delivered.

import { CASE_NOTICE_RETRY_WAITS_MS, CASE_NOTICE_TRY_MAX } from "../../notify/case-outbox-shapes.js";
import type { CaseNoticeView } from "../../notify/case-outbox-status.js";

const n = (k: number): string => k.toLocaleString("en-US");
const RETRY_HOURS = Math.round(CASE_NOTICE_RETRY_WAITS_MS.reduce((a, b) => a + b, 0) / 3_600_000);
const alerts = (k: number): string => `${n(k)} ${k === 1 ? "alert" : "alerts"}`;

export const CASE_ALERT_WORDS = Object.freeze({
  title: "Case alerts",
  case_title: "Alerts for this case",
  get unread() {
    return readFailures.notices();
  },
  get read_failed() {
    return readFailures.caseNotices();
  },
  no_receipt: (at: string) => `No alert receipt for this case, open since ${at}.`,
  counts: (s: { pending: number; retrying: number; failed: number; accepted: number; withheld: number }): string =>
    `${alerts(s.pending)} waiting to send${s.retrying === 0 ? "" : ` (${n(s.retrying)} after a failed try)`}, ${n(s.failed)} failed, ${n(s.accepted)} accepted by the mail service or Slack, ${n(s.withheld)} not sent on purpose.`,
  accepted_note:
    "Accepted means the mail service or Slack took the alert. For email, ask the recipient to check their inbox.",
  retry_note: `An alert that fails is tried again, up to ${CASE_NOTICE_TRY_MAX} tries over about ${RETRY_HOURS} hours. A repeat carries the same Notice ID.`,
  failed: (k: number) =>
    failureCopy`Warden recorded no provider acceptance for ${alerts(k)} after ${CASE_NOTICE_TRY_MAX} tries. For email, Send Notice test tests the whole Notice topic. Check the run log for the outcome and ask each intended recipient to check their inbox.`,
  writer_held: "Case alerts wait until Warden proves that an older scanner cannot send them at the same time.",
  waiting_commit: (k: number): string =>
    `${n(k)} ${k === 1 ? "run waits" : "runs wait"} for its cases to be recorded before its alerts can go out.`,
  proof_unread: (k: number): string =>
    readFailures.noticeProof("incomplete", alerts(k), k === 1 ? "waits" : "wait", k === 1 ? "it" : "them"),
  bridge_held: (k: number): string =>
    `${alerts(k)} ${k === 1 ? "waits" : "wait"} for room in the previous release's alert record.`,
  partial: "The list of runs to check for alerts was incomplete.",
  at_capacity: "The alert record is full. Older alerts stay in their runs' records.",
  kind: (kind: CaseNoticeView["kind"]): string =>
    kind === "blinded" ? ACCOUNT_STATUS_WORDS.blinded : ACCOUNT_STATUS_WORDS.under_attack,
  destination: (v: Pick<CaseNoticeView, "target">): string =>
    v.target === undefined ? "Email via the Notice topic" : `Slack ${v.target.channel_id}`,
  notice_id: "Notice ID",
});

/** Whether a notice needs a person's eye: it is not sent yet, or it failed. */
export function caseAlertOpen(v: Pick<CaseNoticeView, "state">): boolean {
  return v.state === "pending" || v.state === "attempting" || v.state === "failed";
}

/** What happened to one alert, in one plain phrase. Never "sent": only what the provider answered. */
export function caseAlertOutcome(v: CaseNoticeView): string {
  const tries = v.tries?.length ?? 0;
  if (v.proof_unread === true)
    return "Waiting: the run record that proves it could not be read. The run evidence is incomplete. Check Runs.";
  if (v.bridge_held === true) return "Waiting for room in the previous release's alert record";
  switch (v.state) {
    case "provider_accepted":
      return v.target === undefined ? "Accepted by the mail service" : "Accepted by Slack";
    case "attempting":
      return "Sending now; no answer yet";
    case "failed":
      return `Failed: no acceptance recorded after ${n(tries)} tries`;
    case "withheld":
      switch (v.withheld_reason) {
        case "legacy":
          return "Not retried: an earlier alert record exists";
        case "target":
          return "Not sent: Warden no longer sends to this place";
        case "ownership":
          return "Not sent: Warden could not prove only one scanner sends";
        default:
          return "Not sent: its text did not pass the check on outgoing alerts";
      }
    default:
      return tries === 0
        ? "Waiting to send"
        : `Not sent yet: ${n(tries)} of ${CASE_NOTICE_TRY_MAX} tries failed, next try after ${v.retry_after ?? "the next run"}`;
  }
}

/** The times one alert carries, oldest first. */
export function caseAlertClocks(v: CaseNoticeView): string {
  const last = v.tries?.at(-1);
  return [
    `Event ${v.since}`,
    `recorded ${v.committed_at}`,
    ...(last === undefined || v.state === "provider_accepted" ? [] : [`last try ${last.at}`]),
    ...(v.acknowledged_at === undefined ? [] : [`accepted ${v.acknowledged_at}`]),
  ].join(" · ");
}

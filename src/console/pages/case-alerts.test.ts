import { describe, expect, it } from "vitest";
import type { CaseNoticeStatus, CaseNoticeView } from "../../notify/case-outbox-status.js";
import { plainViolations, screenText } from "../words/plain.js";
import { caseAlertsCard } from "./case-alerts.js";
import { publishHistory } from "./settings/alerts.js";

const A = "a".repeat(64);
const B = "b".repeat(64);
const at = "2026-11-18T06:00:00.000Z";
const base = { since: at, detected_at: at, committed_at: at } as const;

function status(notices: CaseNoticeView[]): CaseNoticeStatus {
  return {
    pending: 0,
    retrying: 0,
    waitingForCommit: 0,
    failed: 0,
    accepted: 0,
    fixedAccepted: 0,
    withheld: 0,
    unreadProof: 0,
    compatibilityHeld: 0,
    writerHeld: false,
    partial: false,
    atCapacity: false,
    recent: notices.slice(0, 5),
    notices,
  };
}

describe("a case's own alerts", () => {
  it("dates a waiting alert and reports acceptance separately", () => {
    const html = caseAlertsCard(
      status([
        {
          ...base,
          id: "1".repeat(64),
          case_id: A,
          kind: "under_attack",
          state: "pending",
          tries: [{ at, outcome: "send_failed" }],
          retry_after: "2026-11-18T06:01:00.000Z",
        },
        {
          ...base,
          id: "2".repeat(64),
          case_id: A,
          kind: "blinded",
          state: "failed",
          attempt_at: at,
          tries: Array.from({ length: 8 }, () => ({ at, outcome: "send_failed" as const })),
        },
        {
          ...base,
          id: "3".repeat(64),
          case_id: A,
          kind: "under_attack",
          state: "provider_accepted",
          attempt_at: at,
          acknowledged_at: at,
          target: { channel_id: "C-0000000c", fp: "c".repeat(64) },
        },
        { ...base, id: "4".repeat(64), case_id: B, kind: "under_attack", state: "provider_accepted" },
      ]),
      A,
    );
    const text = screenText(html);
    expect(text).toContain(
      "Under attack · Email via the Notice topic · Not sent yet: 1 of 8 tries failed, next try at the first scan after",
    );
    expect(text).toContain("Blinded · Email via the Notice topic · Failed: no acceptance recorded after 8 tries");
    expect(text).toContain("Under attack · Channel C-0000000c · Accepted by the channel");
    expect(text).toContain(`recorded ${at}`);
    expect(text).toContain("ask the recipient to check their inbox");
    expect(text).not.toMatch(/\bsent\b(?! yet)/i);
    expect(html.match(/<li>/g)).toHaveLength(3);
    expect(html).toContain("cc-alerts warn");
    expect(plainViolations(text, { keepers: 1 })).toEqual([]);
  });

  it("says nothing for a case with no alert, and says so when the record could not be read", () => {
    expect(caseAlertsCard(status([]), A)).toBe("");
    expect(caseAlertsCard(undefined, A)).toBe("");
    expect(screenText(caseAlertsCard("unread", A))).toContain("could not read its record of case alerts");
  });
});

it("counts only dated provider acceptances on the installed Notice route and reports a partial read", () => {
  const mail = {
    ...base,
    id: A,
    case_id: B,
    kind: "blinded",
    state: "provider_accepted",
    acknowledged_at: at,
  } as const;
  const records = status([
    mail,
    { ...mail, id: B, target: { channel_id: "C-0000000c", fp: B } },
    { ...mail, id: "1".repeat(64), state: "failed" },
    { ...mail, id: "2".repeat(64), acknowledged_at: "2026-11-18T07:00:00Z" },
  ]);
  const show = (caseNotices: CaseNoticeStatus) =>
    publishHistory({ caseNotices, now_ms: Date.parse(at), publishes: null });
  expect(show(records)).toContain("accepted today (UTC) · 1");
  expect(show(records)).not.toContain("Pages · 0");
  expect(show({ ...records, partial: true })).toContain("Reload Alerts");
  expect(show(status([mail, mail]))).toContain("accepted today (UTC) · 1");
  const { acknowledged_at: _ack, ...missing } = mail;
  expect(show(status([missing]))).toContain("Reload Alerts");
});

import { describe, expect, it } from "vitest";
import type { AccountId } from "../model/primitives.js";
import { Token } from "../model/primitives.js";
import { CASE_ALERT_WAITING_MS, caseNoticeSignals } from "./case-notice-signals.js";
import { CASE_NOTICE_RETRY_WAITS_MS } from "./case-outbox-shapes.js";
import type { CaseNoticeStatus, CaseNoticeView } from "./case-outbox-status.js";

const NOW = Date.parse("2026-10-20T12:00:00Z");
const HOUR = 3_600_000;
const ago = (ms: number) => new Date(NOW - ms).toISOString();
const ACCOUNT = "111122223333" as AccountId;
const target = { channel_id: "C-0000000c", fp: "c".repeat(64) };
const notice = (over: Partial<CaseNoticeView>) =>
  ({
    id: "1".repeat(64),
    case_id: "a".repeat(64),
    kind: "under_attack",
    state: "pending",
    since: ago(HOUR),
    detected_at: ago(HOUR),
    committed_at: ago(HOUR),
    ...over,
  }) as CaseNoticeView;
const raised = (notices: CaseNoticeView[], over: Partial<CaseNoticeStatus> = {}) =>
  caseNoticeSignals({ atCapacity: false, notices, ...over } as CaseNoticeStatus, NOW, ACCOUNT);
const tried = (ms: number) => ({
  committed_at: ago(48 * HOUR),
  tries: [{ at: ago(ms), outcome: "send_failed" as const }],
});

describe("the signals a case alert's record raises", () => {
  it.each([
    ["ran out of tries", { state: "failed", ...tried(HOUR) }, "case_alert.email.failed", "given_up"],
    [
      "ran out of tries on a channel",
      { state: "failed", target, ...tried(HOUR) },
      "case_alert.C-0000000c.failed",
      "given_up",
    ],
    [
      "was held back by the check",
      { state: "withheld", withheld_reason: "delivery_gate" },
      "case_alert.email.refused",
      "gate",
    ],
    [
      "went as a fixed alert today although it was committed long ago",
      {
        state: "withheld",
        withheld_reason: "delivery_gate",
        committed_at: ago(48 * HOUR),
        tries: [{ at: ago(HOUR), outcome: "provider_accepted" }],
      },
      "case_alert.email.refused",
      "gate",
    ],
    [
      "was refused in every text today although its last try and its commit are older",
      {
        state: "withheld",
        withheld_reason: "delivery_gate",
        ...tried(30 * HOUR),
        refused_at: ago(HOUR),
      },
      "case_alert.email.refused",
      "gate",
    ],
    [
      "ran out of tries today although its first tries are over a day old",
      {
        state: "failed",
        committed_at: ago(29 * HOUR),
        tries: [28, 27, 6, 5, 4, 3, 2, 1].map((h) => ({ at: ago(h * HOUR), outcome: "send_failed" as const })),
      },
      "case_alert.email.failed",
      "given_up",
    ],
    [
      "still waits after three hours",
      { committed_at: ago(CASE_ALERT_WAITING_MS) },
      "case_alert.email.waiting",
      "waiting",
    ],
  ] as const)("raises an alert that %s", (_, over, subject, why) => {
    expect(raised([notice(over as Partial<CaseNoticeView>)])).toEqual([
      { code: "REPORT_WITHHELD", account: ACCOUNT, subject, facts: { message: "notice", why, count: 1 } },
    ]);
    expect(Token.safeParse(subject).success).toBe(true);
  });

  it.each([
    ["was accepted", { state: "provider_accepted" }],
    ["waits for less than three hours", { committed_at: ago(CASE_ALERT_WAITING_MS - 1) }],
    ["is being sent now", { state: "attempting", committed_at: ago(9 * HOUR) }],
    ["an approver's change stopped", { state: "withheld", withheld_reason: "target" }],
    ["an earlier release already sent", { state: "withheld", withheld_reason: "legacy" }],
    ["ran out of tries over a day ago", { state: "failed", ...tried(24 * HOUR) }],
    [
      "was refused in every text over a day ago",
      { state: "withheld", withheld_reason: "delivery_gate", refused_at: ago(24 * HOUR) },
    ],
    [
      "was held back over a day ago",
      { state: "withheld", withheld_reason: "delivery_gate", committed_at: ago(24 * HOUR) },
    ],
  ] as const)("raises nothing for an alert that %s", (_, over) => {
    expect(raised([notice(over as Partial<CaseNoticeView>)])).toEqual([]);
  });

  it("counts by destination, in a fixed order, and names a record at its limit", () => {
    const failed = notice({ state: "failed", ...tried(HOUR) });
    const signals = raised([failed, notice({ state: "failed", target, ...tried(HOUR) }), failed], { atCapacity: true });
    expect(signals.map((s) => [s.subject, s.facts?.count])).toEqual([
      ["case_alert.C-0000000c.failed", 1],
      ["case_alert.email.failed", 2],
      ["case_alert.record.full", 1],
    ]);
  });

  it("raises nothing from a record it could not read", () => {
    expect(caseNoticeSignals("unread", NOW, ACCOUNT)).toEqual([]);
  });

  it("waits longer than every wait between tries together", () => {
    expect(CASE_NOTICE_RETRY_WAITS_MS.reduce((a, b) => a + b, 0)).toBeLessThan(CASE_ALERT_WAITING_MS);
  });
});

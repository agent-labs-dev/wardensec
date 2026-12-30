import { describe, expect, it } from "vitest";
import type { CaseRecord } from "../run/steps/common.js";
import { frameMail } from "../witness/courier/mail.js";
import { runMailDraft } from "../witness/courier/run.js";
import { gateMail } from "./deliver.js";
import { type CaseDigestInput, caseDigestDraft, caseDigestDue, caseDigestFacts } from "./digest.js";
import { DIGEST_WORDS } from "./words.js";

// Hourly digest: suspected cases page someone once an hour, and only when there is something new:
// suspected cases with jewel reach, high or critical findings outside any case, plans waiting, keeper tasks, holds
// expiring within 12 hours. Counts and code words only; the console page is named, never linked.

const T = (min: number): string => new Date(Date.parse("2026-09-08T09:00:00Z") + min * 60_000).toISOString();
const gate = { packs: [], canaries: [] };
const framed = (d: { subject: string; lines: readonly string[] }) => frameMail(d, { install_seal: null });

const empty: CaseDigestInput = {
  suspected_with_reach: 0,
  suspected: 0,
  findings_outside: { critical: 0, high: 0 },
  plans_waiting: 0,
  keeper_tasks: 0,
  holds_expiring_12h: 0,
};

describe("caseDigestDue", () => {
  it("is due on the first run of each hour, and on the first run ever", () => {
    expect(caseDigestDue(T(61), T(55))).toBe(true);
    expect(caseDigestDue(T(70), T(61))).toBe(false);
    expect(caseDigestDue(T(5), null)).toBe(true);
    expect(caseDigestDue(T(5), T(5))).toBe(false);
  });
});

it("distinguishes a new suspected case from ordinary change-check mail", () => {
  const finished = "2026-10-19T07:00:40Z";
  const run = runMailDraft({
    profile: "log",
    state: "DEGRADED",
    finished,
    counts: { new: 0, changed: 0, reopened: 0, resolved: 0, open_critical: 0, open_high: 0 },
    reasons: ["incomplete"],
    alarms: [],
    license: [],
  });
  expect(caseDigestDraft(null, { profile: "log", count: 0, finished })).toBeNull();
  const notice = caseDigestDraft(null, { profile: "log", count: 1, finished });
  // The subject says what happened, with no prefix and no run name; the frame adds the account.
  expect(notice?.subject).toBe("1 new suspected case");
  expect(frameMail(notice as NonNullable<typeof notice>, { install_seal: null, account: "111122223333" }).subject).toBe(
    "1 new suspected case (account ending 3333)",
  );
  expect(run.subject).toBe("Change check done with limits: 0 new findings, 0 critical open");
  expect(notice?.lines.slice(0, 2)).toEqual([
    "1 new suspected case. Open the Suspected section in Cases.",
    "Found by the Change check that finished 19 Oct 2026, 07:00 UTC.",
  ]);
  expect(notice?.lines.at(-1)).toBe("Digest ID: 19 Oct 2026, 07:00:40 UTC, Change check. A repeat has the same ID.");
  expect(gateMail(framed(notice as NonNullable<typeof notice>), "notice", gate).ok).toBe(true);
});

it("names the scan its counts run through and sends findings detail to Findings", () => {
  const finished = "2026-10-19T07:00:40Z";
  const d = caseDigestDraft(
    { ...empty, findings_outside: { critical: 1, high: 0 }, plans_waiting: null, keeper_tasks: null },
    { profile: "full", count: 0, finished },
  );
  expect(d?.lines).toContain("Counts through the Full scan that finished 19 Oct 2026, 07:00 UTC.");
  expect(d?.lines.join(" ")).toContain(DIGEST_WORDS.findings_counts);
  expect(d?.lines.at(-1)).toBe("Digest ID: 19 Oct 2026, 07:00:40 UTC, Full scan. A repeat has the same ID.");
  // Without findings the counts line about Findings is not added.
  const quiet = caseDigestDraft({ ...empty, plans_waiting: 1 }, { profile: "log", count: 0, finished });
  expect(quiet?.lines.join(" ")).toContain("Counts through the Change check that finished 19 Oct 2026, 07:00 UTC.");
  expect(quiet?.lines.join(" ")).not.toContain(DIGEST_WORDS.findings_counts);
  expect(gateMail(framed(d as NonNullable<typeof d>), "notice", gate).ok).toBe(true);
});

describe("caseDigestDraft", () => {
  it("sends nothing when there is nothing to say", () => {
    expect(caseDigestDraft(empty)).toBeNull();
    // Unread counts do not send a digest.
    expect(caseDigestDraft({ ...empty, plans_waiting: null, keeper_tasks: null, holds_expiring_12h: null })).toBeNull();
  });

  it("omits unread counters and names the console page", () => {
    const d = caseDigestDraft({
      ...empty,
      suspected_with_reach: 2,
      suspected: 5,
      findings_outside: { critical: 1, high: 3 },
      plans_waiting: 1,
      keeper_tasks: null,
    });
    expect(d?.subject).toBe("Last hour: 5 new suspected cases, 4 high or critical findings, 1 plan waiting");
    const body = d?.lines.join(" ") ?? "";
    expect(body).toContain("Suspected cases that can reach a protected resource: 2.");
    expect(body).toContain("Findings outside cases: 1 critical, 3 high.");
    expect(body).toContain("Response plans waiting for a passkey: 1.");
    // A zero is not news, and an unread count is not printed.
    expect(body).not.toMatch(/jewel|not read|Approver tasks open:|Holds that end/);
    expect(body).toContain("Open the Suspected section in Cases and check Findings.");
    expect(gateMail(framed(d as NonNullable<typeof d>), "notice", gate).ok).toBe(true);
  });

  it("agree on findings and omit unread counts", () => {
    const draft = caseDigestDraft({
      ...empty,
      findings_outside: { critical: 1, high: 2 },
      plans_waiting: null,
      keeper_tasks: null,
      holds_expiring_12h: null,
    });
    if (draft === null) throw new Error("expected hourly digest");
    const mail = framed(draft);
    expect(mail.subject).toBe("Last hour: 3 high or critical findings");
    expect(mail.lines[0]).toBe("Last hour: 3 high or critical findings. Read them on the Findings page of your");
    expect(mail.lines).toContain("Findings outside cases: 1 critical, 2 high.");
    expect(draft.lines.join(" ")).not.toMatch(
      /carries no findings|names no resource|not read|waiting for a passkey|Approver tasks open|Holds that end/,
    );
    expect(gateMail(mail, "notice", gate).ok).toBe(true);
  });

  it("is sent for a hold about to end even when nothing else happened", () => {
    expect(caseDigestDraft({ ...empty, holds_expiring_12h: 1 })?.subject).toBe(
      "Last hour: 1 hold ends within 12 hours",
    );
  });
});

describe("caseDigestFacts", () => {
  const rec = (status: string, opened: string, jewels: number, findings: string[] = []): CaseRecord =>
    ({
      case: {
        case_id: "a".repeat(64),
        status,
        opened_at: opened,
        findings,
        blast_radius: jewels === 0 ? null : { jewels: Array.from({ length: jewels }, () => ({})) },
      },
    }) as unknown as CaseRecord;
  const finding = (id: string, sev: string, state: string, first: string) =>
    ({ finding_id: id, severity: { assigned: sev }, state, first_seen: first }) as never;

  it("counts what is new in the hour: suspected cases with reach, and severe findings no case holds", () => {
    const f = caseDigestFacts({
      since: T(0),
      cases: [
        rec("suspected", T(10), 1),
        rec("suspected", T(20), 0),
        rec("suspected", T(-90), 2),
        rec("active_attack", T(10), 3, ["f/1"]),
      ],
      findings: [
        finding("f/1", "critical", "NEW", T(5)),
        finding("f/2", "high", "NEW", T(5)),
        finding("f/3", "high", "PERSISTING", T(-200)),
        finding("f/4", "medium", "NEW", T(5)),
        finding("f/5", "critical", "REOPENED", T(30)),
      ],
      plans_waiting: null,
      keeper_tasks: null,
      holds_expiring_12h: null,
    });
    expect(f).toEqual({
      suspected_with_reach: 1,
      suspected: 2,
      findings_outside: { critical: 1, high: 1 },
      plans_waiting: null,
      keeper_tasks: null,
      holds_expiring_12h: null,
    });
  });
});
